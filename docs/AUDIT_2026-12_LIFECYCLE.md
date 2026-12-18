# Audit note: concurrency, lifecycle, allocation and benchmarking (2026-12-18)

Scope: SPSC queue, pipeline shutdown and packet ownership, hot-path heap
allocation, benchmark methodology. Audited commit: `9a3540f` (upstream `main`,
v1.0.0 plus fixes). Work branch: `fix/aegis-lifecycle-and-benchmarking`.

## 1. Baseline (unmodified `9a3540f`)

| Check | Environment | Result |
|---|---|---|
| Release build + `aegis_tests` | Windows 11, MinGW-w64 GCC 15.2.0, `-O3 -march=native` | 8/8 test functions pass |
| Release build + `aegis_tests` | WSL2 Ubuntu 22.04, GCC 11.4.0 | pass |
| ThreadSanitizer `aegis_tests` | WSL2, GCC 11.4.0, `-O1 -g`, ASLR disabled via `setarch -R` | 0 reports (the old tests never exercise shutdown with queued data, parse failures or reverse-direction traffic) |
| `aegis_benchmark` | Windows, same build | ran; numbers kept only as historical context (see 09_BENCHMARK.md) |

Without `setarch -R`, TSan aborts on this WSL kernel (6.18) with "unexpected
memory mapping". That is a TSan/ASLR incompatibility, not a code defect.

## 2. Verified queue topology

Each queue was checked against the code for exactly one producer and one
consumer thread.

| Queue | Producer | Consumer | v1.0 status |
|---|---|---|---|
| `LoadBalancer::input_queue_` (one per LB) | reader thread | that LB thread | SPSC holds |
| `PacketWorker::input_queue_` (one per worker) | the LB owning the worker's slice | that worker | SPSC holds: `LBManager` gives each LB a disjoint slice `[i*W, (i+1)*W)` |
| `worker_to_writer_queues_[j]` | worker j | writer thread | SPSC holds |
| `PacketBufferPool::free_indices_` | **writer (release) and reader (release on parse failure / EOF)** | reader (acquire) | **violated: two producers** |

## 3. Findings (all verified against code; each now has a test)

| # | Defect in `9a3540f` | Consequence | Fix |
|---|---|---|---|
| F1 | `shutdown()` made `blockingPop()` return `false` immediately, even with queued elements; worker/LB loops exit on a `running_` flag | Queued and in-flight packets could be abandoned, and their pool blocks leaked | Graceful `close()`: `blockingPop` returns false only when closed **and** drained; stages loop on `blockingPop` |
| F2 | `waitForCompletion()` polled "all queues empty" at one instant | A packet held by a thread between queues is invisible, so shutdown could start while work was in flight | Close propagates downstream (reader, then LBs, then workers, then writer); joins happen in topology order |
| F3 | Pool free list had two producers (writer and reader) | Data race on ring slots and lost index updates, i.e. leaked or duplicated blocks | Writer is the only releaser; the reader keeps rejected blocks as a reusable spare; the engine returns it after joining |
| F4 | `FiveTupleHash` is direction-dependent, and the LB uses it for dispatch | Both directions of a flow can reach different workers. Blocked connections leaked server-to-client packets: in the A/B run below, v1.0 forwarded **8,952 packets that its rules should have dropped** (269,449-packet corpus, 1 LB x 2 workers) | Symmetric `flowHash()` for dispatch |
| F5 | The LB index (`h % L`) and worker index (`h % W`) use the same hash bits | With L=2, W=2 only workers 0 and 3 receive traffic | Worker index uses `(h / L) % W`, with a finalising mixer |
| F6 | `blockingPush(T item)` takes its argument by value | A failed push destroys the caller's element (matters for move-only types) | `const T&`/`T&&` overloads; the element is consumed only on success |
| F7 | Worker built `std::string domain_str` per packet; `isDomainBlocked` copied and lowercased the domain and **every wildcard pattern** per lookup; `shouldBlock` is `noexcept` but allocates | 50 to 54 heap allocations per lookup with 50 patterns (measured); any `bad_alloc` would hit `std::terminate` | `RuleReader` + allocation-free `string_view` matching; `shouldBlock` is diagnostic only and no longer `noexcept` |
| F8 | Rule snapshots used `std::atomic_load(shared_ptr)`, documented as "lock-free RCU, zero lock contention" | libstdc++/MSVC implement it with a mutex pool, plus a shared refcount RMW per packet | Worker reads a version counter (one acquire load); it re-snapshots only after an update |
| F9 | `PcapReader` treated a truncated or oversized record as EOF | Corrupt input reported success; jumbo frames silently ended the run | `ReadStatus` (EOF / TRUNCATED / OVERSIZED); `processFile()` returns false |
| F10 | Output write failures were ignored | With the disk full, v1.0 reported success for a truncated output file (observed during this audit) | Write and flush errors are counted; `processFile()` returns false |
| F11 | `LoadBalancer::per_worker_counts_` (plain `vector<uint64_t>`) and `ConnectionTracker` counters are non-atomic but readable via `getStats()` from any thread | Data race if statistics are read while the pipeline runs | Single-writer `std::atomic` counters (relaxed load+store, no RMW) |
| F12 | `RuleManager::parseIP` shifted by a negative amount for inputs with more than 3 dots (UB); `loadRules` threw on malformed ports and did not handle CRLF | UB / exceptions on bad rule files | Hardened parsing |

Checked and found correct: the SPSC acquire/release pairing, power-of-two
masking, unsigned index wraparound, worker-side release (v1.0 already sent DROP
packets to the writer, contrary to 03_ARCHITECTURE.md), and the absence of
allocation in `ConnectionTracker` and the parsers.

## 4. Decisions

* **No RAII/move-only packet handle.** `PacketView` stays a trivially copyable
  handle. Ownership transfer is "successful push", enforced by the topology
  and verified by accounting: `buffers_outstanding == 0`, `invalid_releases
  == 0` and `residual_packets == 0` are asserted after every engine test. A
  move-only handle would touch every stage and the queue's element type for
  little additional safety, given a single release point.
* **Single-use engine lifecycle.** `processFile()` runs once per `DPIEngine`.
  Re-arming closed queues would need a quiescent reset protocol, and "repeated
  execution" is covered by constructing fresh engines (tested 25 times).
* **`stop()` is graceful.** It stops ingestion and drains everything already
  read. There is no cancellation of in-flight packets, so no packet can be
  lost by stopping.
* **Index caching in the queue** (producer caches `read_idx`, consumer caches
  `write_idx`) was added as standard SPSC practice. It was not A/B-measured in
  isolation.
* **Exact domain rules stay case-sensitive** (v1.0 semantics); wildcard rules
  stay ASCII case-insensitive. This is called out as a limitation rather than
  silently changed.

## 5. Validation summary

See 09_BENCHMARK.md for measured numbers and README "Testing" for the commands.
Release (Windows MinGW and Linux GCC), ASan+UBSan (Linux GCC 11) and TSan
(Linux GCC 11) all pass the 9 test groups plus the benchmark smoke test.
