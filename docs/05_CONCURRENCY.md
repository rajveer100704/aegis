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

### Close semantics (graceful)

| Operation | Behaviour |
|---|---|
| `close()` / `shutdown()` | Idempotent. Further pushes fail. Published elements stay poppable. |
| `tryPush` / `push` | Returns false if full **or closed**. On failure the argument is not consumed (`const T&` / `T&&` overloads). |
| `blockingPush` | Spins (64 × `pause`, then `yield`) until space is available. Returns false if the queue is or becomes closed; the caller still owns the element. |
| `tryPop` / `pop` | Returns false if empty. |
| `blockingPop` | Returns true with an element, or false only once the queue is **closed and drained**. |
| `drained()` | Consumer-side: closed and empty. |

The close flag is stored with release and loaded with acquire. **Contract:**
`close()` is called by the producer after its last push, or by a thread that
has joined the producer. Every push then happens-before the close, so a
consumer that observes `closed` (acquire) also sees every element; one final
`tryPop` distinguishes "drained" from "residual". `close()` may also be
called from a third thread to cancel a producer stuck in `blockingPush`. A
push that races with such a close either fails (the caller keeps the element)
or succeeds and remains visible to `pop()`/`drained()`. It is never silently
destroyed.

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

## 7. Known limitations

* Blocking operations busy-spin/yield: each pipeline thread consumes CPU while
  idle. With more pipeline threads than cores (e.g. 1 LB × 2 workers = 5
  threads on 4 vCPUs) throughput becomes scheduler-dependent and noisy.
* The writer polls `L·W` queues round-robin (batch of 64 per queue), so global
  output order differs from input order. Per-flow order (both directions) is
  preserved and tested.
* `PacketView` is ~128 bytes and is copied through three queues per packet.
