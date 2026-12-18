# Concurrency & Lock-Free Design: Aegis Packet Engine

This page describes what the code in `include/lock_free_queue.h`,
`src/load_balancer.cpp`, `src/fast_path.cpp` and `src/dpi_engine.cpp`
actually does. The 2026-12 audit (`AUDIT_2026-12_LIFECYCLE.md`) lists what
changed and why.

## 1. Queue topology (verified)

Every arrow is a separate bounded `LockFreeSPSCQueue` with exactly one
producer thread and one consumer thread.

```
reader ──► LB[i].input            (L queues)       producer: reader     consumer: LB i
LB[i]  ──► worker[j].input        (W per LB)       producer: LB i       consumer: worker j
                                                   j ∈ [i·W, (i+1)·W)   (disjoint slices)
worker[j] ──► writer_queue[j]     (L·W queues)     producer: worker j   consumer: writer
writer ──► PacketBufferPool free list              producer: writer     consumer: reader
```

* `LBManager` gives each load balancer a disjoint slice of workers, so no
  worker queue has two producers.
* The pool free list is SPSC too: only the writer releases blocks while the
  pipeline runs. The reader never releases. It keeps blocks that never
  entered the pipeline (parse failure, EOF, read error) as a single reusable
  spare, which the engine returns after all threads are joined.
* Dispatch uses `flowHash()`, which is direction-independent
  (`flowHash(t) == flowHash(t.reverse())`). Both directions of a connection
  therefore reach the same worker, whose private `ConnectionTracker` owns the
  flow. The LB index is `h % L` and the worker index is `(h / L) % W`, so the
  two levels use different parts of the hash.

The queue is **SPSC only**. It is not MPSC or MPMC, and two concurrent
producers (or consumers) are a data race.

## 2. SPSC queue algorithm

* Storage: `std::unique_ptr<T[]>` of `Capacity` slots, allocated once in the
  constructor. `Capacity` must be a non-zero power of two (`static_assert`).
* Indices: free-running `size_t` counters `write_idx` (producer-owned) and
  `read_idx` (consumer-owned). `size = write − read` and
  `slot = idx & (Capacity − 1)`. Both stay correct across unsigned wraparound
  because `Capacity` divides 2^64.
* Full: `write − read == Capacity`. Empty: `write == read`.

### Memory ordering

| Step | Operation | Ordering | Why |
|---|---|---|---|
| producer reads its own index | `write_idx.load` | relaxed | only this thread writes it |
| producer checks space | `read_idx.load` | **acquire** | the consumer finished moving out of the slot before releasing it |
| producer publishes | write slot, then `write_idx.store(w+1)` | **release** | the slot contents happen-before the consumer's acquire |
| consumer checks data | `write_idx.load` | **acquire** | pairs with the producer's release; the slot is fully written |
| consumer frees the slot | move out, then `read_idx.store(r+1)` | **release** | pairs with the producer's acquire |

Each side caches the other side's index (`cached_read` / `cached_write`, on
its own cache line) and reloads it only when the queue looks full or empty.
This avoids a cross-core cache-line transfer on every operation. Layout: the
ring pointer, the `closed` flag, producer state and consumer state each sit on
separate 64-byte lines. `tryPush` and `tryPop` are wait-free; there are no CAS
loops.

### Close and cancel semantics

| Operation | Behaviour |
|---|---|
| `close()` / `shutdown()` | **Graceful end of stream.** Idempotent. Further pushes fail. Published elements stay poppable. **Precondition:** happens-after the producer's last push. |
| `cancel()` | **Abort**, callable from any thread at any time. Wakes blocked producers and consumers. Not a completion signal. Never used by the pipeline. |
| `tryPush` / `push` | Returns false if full **or closed/cancelled**. On failure the argument is not consumed (`const T&` / `T&&` overloads). |
| `blockingPush` | Spins (64 × `pause`, then `yield`) until space is available. Returns false if the queue is or becomes closed or cancelled; the caller still owns the element. |
| `tryPop` / `pop` | Returns false if empty. |
| `blockingPop` | Returns true with an element, or false once the queue is closed/cancelled **and** found empty. |
| `drained()` | Consumer side: closed and empty. Final after `close()`; only a snapshot after `cancel()`. |

**Why `close()` needs a precondition.** Consider this interleaving:

1. The producer passes its "closed?" check.
2. The producer is preempted before writing the slot.
3. Another thread calls `close()`.
4. The consumer sees `closed`, finds the queue empty, and returns false.
5. The producer resumes and publishes. Its push returns **true**, but nobody will pop the element.

No memory ordering prevents this; it is allowed even if every operation is `seq_cst`, because the producer simply has not stored yet. The only fixes are a per-push handshake (a full fence on every push) or a contract. Aegis uses the contract: `close()` is called by the producer thread itself, or by a thread that has joined (or otherwise synchronised with) the producer. Then every push happens-before the release store of `closed`, the consumer's acquire load of `closed` makes all of them visible, and one final `tryPop` separates "drained" from "residual". Under the contract, `blockingPop()` returning false is final.

**`cancel()`** keeps the "wake a blocked thread" ability without the completion promise. A push racing with `cancel()` either fails (the caller keeps the element) or succeeds. A successful one may land after the consumer has already returned false. Nothing is destroyed or duplicated: after joining both threads, the owner reclaims leftovers with `pop()`. The `cancel()` stress test (`aegis_tests queue`) observes this race in practice: 25 elements reclaimed over 300 rounds in one Windows run. That is why third-thread `close()` cannot be the completion signal.

**Enforcement.** With `-DAEGIS_QUEUE_CONTRACT_CHECKS=ON`, which sanitizer builds force on, the queue keeps one extra atomic word. Every push brackets itself with two read-modify-writes on it: one sets an in-flight bit before the closed-check, the other clears the bit after publication. `close()` performs one read-modify-write that sets a closing bit *before* it stores `closed`. Read-modify-writes on one object are totally ordered, so for every push exactly one case holds:

* `close()` came first: the push sees the closing bit and fails.
* `close()` came during the push: it sees the in-flight bit and reports a contract violation (by default, print and abort).
* `close()` came after the push: it synchronises with the clearing operation, so the element is visible to any consumer that sees `closed`.

An overlap therefore cannot go unreported. An earlier version used a separate in-flight flag that `close()` loaded after storing `closed`. That was incomplete: the producer could publish and clear its flag between those two steps, stranding an element without a report. The PR #1 review reported this, and a property test now catches it (below). The check does not prove that a non-overlapping `close()` was properly ordered (for example, called from a thread with no synchronisation at all); that remains the caller's obligation. Release builds keep the fence-free fast path. A deterministic test forces a `close()` inside a push (via an element whose assignment operator calls `close()`) and checks that it is reported, while `cancel()` and compliant `close()` calls are not. A property test races `close()` from a third thread against a push and a consumer for 20,000 rounds (3,000 under sanitizers), and asserts that every stranded element was reported. It failed in 3 of 3 runs against the earlier flag-based check.

**Where the pipeline calls `close()`:** each call is made by the queue's sole producer after its last push, or after joining it. Specifically:

* the reader closes LB inputs at the end of its loop;
* `waitForCompletion()` closes LB inputs again after joining the reader (or after the externally feeding caller has finished);
* each LB closes its worker queues once its own input has drained;
* each worker closes its writer queue once its own input has drained;
* `PacketWorker::stop()` / `LoadBalancer::stop()` close their own input and carry the same documented precondition: the upstream producer must already be stopped.

C++17 has no `std::atomic::wait`, so blocking operations spin with a bounded
`pause` → `yield` backoff. The backoff only affects CPU usage; termination is
decided by the close flag, never by a timeout or sleep.

## 3. Pipeline shutdown protocol

Close propagates downstream. Each stage closes the queues it is the sole
producer of, once its own input is closed and drained:

1. **Reader** stops at EOF, on a read error, or when `requestStop()`/`stop()`
   is called, then closes every LB input queue.
2. **Each LB** keeps forwarding until its input is closed and drained, then
   closes its worker queues.
3. **Each worker** processes every queued packet (FORWARD and DROP alike),
   pushes it to its writer queue (waiting for space if necessary), then
   closes the writer queue.
4. **Writer** keeps polling until *every* writer queue is closed and drained.
   It cannot exit while any worker can still produce.
5. `waitForCompletion()` joins in the same order (reader, LBs, workers,
   writer). It then reclaims and counts any residual packets (expected 0;
   asserted by the tests), returns the reader's spare block, and flushes and
   closes the output file.

`processFile()` returns true only if all of the following hold:

* the reader reached EOF;
* nothing was rejected at any stage (`reader_rejected`, `stage_rejected`);
* there were no write errors and no residual packets;
* every pool block is back (`buffers_outstanding == 0`);
* no invalid release occurred.

A packet whose push is refused cannot be released (only the writer releases),
so a leak caused by a contract breach shows up in these counters and can never
be reported as success.

No step relies on sleeping or on observing all queues empty at one instant.
Because nothing upstream is closed before its producer has finished, no
`blockingPush` can fail inside the pipeline (`reader_rejected`,
`packets_rejected` and `output_rejected` are expected to stay 0).

Deadlock freedom: every blocking producer waits on a consumer that keeps
consuming until its input is closed, and inputs are only closed by producers
that have finished. The writer never blocks on a queue. The reader waits for
pool blocks only while the writer is releasing them, and it re-checks the
stop flag while waiting.

### Lifecycle

* `PacketWorker` / `LoadBalancer`: `start()` once (a second call is a no-op).
  `stop()` closes the input queue and joins; it is idempotent. `join()` only
  waits. Stop upstream stages before downstream ones (`LBManager::stopAll()`
  before `WorkerManager::stopAll()`).
* `DPIEngine`: single-use. `initialize()` → `processFile()` (or `start()` +
  external feeding + `waitForCompletion()`). `stop()`, `requestStop()` and
  `waitForCompletion()` are thread-safe and idempotent (a lifecycle mutex
  serialises the join sequence). A second `processFile()` returns false.

## 4. Backpressure

All queues are bounded. Full queues make the producer wait: the reader waits
on LB queues, LBs on worker queues and workers on writer queues. An exhausted
pool makes the reader wait for the writer. Nothing is dropped because a queue
is full. This is offline-replay semantics; a live-capture mode would need an
explicit drop policy and counters (not implemented).

## 5. Rule-table concurrency

`RuleManager` is copy-on-write: writers copy the table under `write_mutex_`,
publish it with `std::atomic_store(shared_ptr)`, and then increment
`version_` (release). Workers do not call `std::atomic_load(shared_ptr)` per
packet; libstdc++ and MSVC implement it with an internal lock. Each worker
owns a `RuleReader` that does one acquire load of `version_` per check and
re-snapshots only when the version changes. Rule changes are therefore
visible to a worker at its next packet after the update; connections already
marked DROP stay blocked (sticky).

## 6. Thread affinity

The engine does not pin its threads. The benchmark can pin its producer,
consumer and single-threaded runs (`--pin A,B`) using
`pthread_setaffinity_np` on Linux or `SetThreadAffinityMask` on Windows. A
failure is reported and the run continues unpinned.

## 7. Stall diagnostics

`aegis_tests` has an opt-in watchdog (`AEGIS_TEST_WATCHDOG_SEC`, set to 300 s
for every CTest group, below the 900 s CTest timeout). If no test or engine run
completes within that time, it prints the current test and two
`DPIEngine::diagnosticSnapshot()` dumps 10 s apart: per-stage queue depth,
closed flags, thread-running flags, counters, pool occupancy, and on Linux
process RSS/swap and system memory. If the two snapshots differ, the pipeline
is slow and the watchdog keeps waiting. It aborts with "no forward progress"
only if an engine is running and its state is identical in both snapshots.
With no running engine (the test thread is generating or verifying data), it
only reports. The snapshot reads only atomics and takes no lock.

## 8. Known limitations

* Blocking operations busy-spin/yield: each pipeline thread consumes CPU while
  idle. With more pipeline threads than cores (e.g. 1 LB × 2 workers = 5
  threads on 4 vCPUs) throughput becomes scheduler-dependent and noisy.
* The writer polls `L·W` queues round-robin (batch of 64 per queue), so global
  output order differs from input order. Per-flow order (both directions) is
  preserved and tested.
* `PacketView` is ~128 bytes and is copied through three queues per packet.
