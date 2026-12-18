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

Final validation of the code at `8a53661` (32 test functions in 9 CTest
groups, plus the benchmark smoke test). Commands are in the README; measured
benchmark numbers are in 09_BENCHMARK.md.

| Platform / build | Result | Sanitizer reports | Contract checks |
|---|---|---|---|
| Windows 11, MinGW GCC 15.2, Release `-O3 -march=native` | 10/10 CTest | n/a | off |
| Windows, Release with `AEGIS_QUEUE_CONTRACT_CHECKS=ON` | 32/32 test functions | n/a | on, 0 violations |
| WSL2 Ubuntu 22.04, GCC 11.4, Release | 10/10 CTest (30 s) | n/a | off |
| Linux ASan+UBSan (`-j1`) | 10/10 CTest (42 s) | 0 | on, 0 violations |
| Linux TSan (`-j1`, `setarch -R`) | 10/10 CTest (228 s; engine 160 s) | 0 | on, 0 violations |
| MSVC | not run locally (CI only) | — | — |

The TSan stall seen once at `87457a4` is discussed in §6. It did not recur,
and its root cause is undetermined.

## 6. Follow-up: TSan stall investigation and close contract

### 6.1 The observation

One TSan CTest run (tree at `87457a4`, WSL2, GCC 11.4, `-j1`, ASLR disabled
with `setarch -R`) hit the 900 s CTest `TIMEOUT` in the `engine` group (911 s
reported). The last line printed was the start of the repeated-runs /
lifecycle test. Before the watchdog existed nothing else was captured. The
run happened shortly after WSL was restarted following a host disk-full
incident.

### 6.2 Reproduction attempts (all TSan unless noted)

| Run | Tree | Iterations | Result | Engine-group wall time |
|---|---|---|---|---|
| CTest | `87457a4` | 1 | **timeout** | > 900 s |
| isolated probe with per-test timestamps | `87457a4` | 1 | pass | 194 s (lifecycle test: 38 s) |
| stress loop, `/proc` snapshot on stall | `87457a4` | 4 | 4 pass | 368, 191, 189, 191 s |
| CTest | `fb02cce` | 1 | completed; failed on a TSan false positive in the new watchdog (see 6.5) | 217 s |
| CTest | `75a5286` | 1 | pass | 216 s |
| `/usr/bin/time -v` profile | `75a5286` | 1 | pass | 224 s |
| stress loop with watchdog, RSS and faults | `2c131c9` | 6 | 6 pass | 317, 201, 291, 179, 194, 142 s |
| **Release** (non-TSan) loop | `87457a4` | 40 | 40 pass | 23–45 s |

The stall did not recur in 13 further TSan executions of the engine group or
in 40 Release executions.

### 6.3 What the evidence shows

* **No deadlock found by audit.** Every `close()` call site was re-checked
  (§6.4). The writer only marks a queue done after an acquire load of `closed`
  plus an empty check, and every close happens after its producer's last push.
  The externally fed lifecycle path (the test thread acting as reader) keeps
  one pool acquirer and one releaser.
* **No contract violation observed.** Sanitizer builds now report any
  `close()` that overlaps a push. All 32 test functions under ASan+UBSan and
  under TSan, plus a Windows Release build with the checks forced on, reported
  none.
* **TSan serialises the spinning pipeline.** Under TSan the engine process
  received 69–101% CPU in total (one core), although it runs 5–11 spinning
  threads on 4 vCPUs. It recorded about 940,000 involuntary context switches
  per engine-group run, and wall time varied 2.6× (142–368 s) across identical
  runs. Peak RSS was steady at 2.33–2.34 GB, with no major faults and no swap
  (vmstat over 83 samples: 0 KB swapped, at least 1.9 GB free).
* **Root cause: undetermined.** The 911 s run is 2.5× the slowest observed
  pass. That is consistent with the extreme tail of the TSan
  serialisation-plus-scheduler variance above (possibly worsened by host
  activity after the WSL restart), but this was **not proven**: no state was
  captured during the stall. A real stall now produces evidence (§6.6).

### 6.4 Queue close/push/pop race (re-audit)

The race is real. Here is the sequence:

1. The producer passes the `closed` check.
2. The producer is preempted.
3. Another thread calls `close()`.
4. The consumer sees `closed` and an empty queue, and `blockingPop()` returns false.
5. The producer publishes. Its push returns **true**, and the element is stranded.

No memory ordering prevents this; the interleaving is allowed even with all
operations `seq_cst`. The `cancel()` stress test observes it in practice:
25 elements over 300 rounds in one Windows run, 8 in another.

Resolution (smallest correct design; no fence added to the Release fast path):

* `close()` is the completion signal, with the **precondition** that it
  happens-after the producer's last push. All pipeline call sites satisfy it;
  `PacketWorker::stop()`, `LoadBalancer::stop()` and `DPIEngine` external
  feeding document it.
* `cancel()` is the third-thread abort. A racing push may strand an element,
  which is never destroyed and is reclaimed by `pop()` after joining.
* `AEGIS_QUEUE_CONTRACT_CHECKS` (forced on in sanitizer builds) reports every
  overlapping `close()`. It is tested deterministically and by a racing
  property test. The first version, a Dekker-style in-flight flag, could miss
  an overlap whose push published and cleared its flag between `close()`'s
  store and its load. It was replaced by read-modify-writes on a single word
  after the PR #1 review (see §7).
* `processFile()` now also fails on `stage_rejected`, `buffers_outstanding`
  or `invalid_releases` being non-zero, so a stranded block can never be
  reported as success.

### 6.5 Issues found and fixed during this follow-up

| Issue | Fix |
|---|---|
| Third-thread `close()` could make `blockingPop()` report completion before an in-flight push published | Contract + `cancel()` + checked mode (§6.4) |
| `processFile()` success did not require all blocks returned and no stage rejections | Success criteria extended; tests assert `stage_rejected == 0` |
| Benchmark metadata recorded the git SHA at CMake configure time, so incremental builds reported a stale commit | Build-info header regenerated on every build |
| Watchdog's `condition_variable::wait_for` caused a TSan "double lock" report in every group. libstdc++ 11 uses `pthread_cond_clockwait`, which GCC 11's TSan does not intercept (tooling limitation, not an Aegis race) | Atomic stop flag polled in 100 ms slices |

### 6.6 Diagnostics now in place

Every CTest group runs with `AEGIS_TEST_WATCHDOG_SEC=300`. If nothing
completes for 300 s, the watchdog prints the current test, two
`DPIEngine::diagnosticSnapshot()` dumps 10 s apart (per-stage queue depth,
closed and running flags, counters, pool occupancy), and process and system
memory. It aborts only if a running pipeline is frozen. The opt-in
`aegis_tests watchdog_selftest` group demonstrates this on a deliberate
missing-close stall. On Windows and on Linux TSan it aborted after printing
identical snapshots that show the unclosed LB input.

### 6.7 Remaining TSan limitations

* TSan needs ASLR disabled on this WSL kernel (`setarch -R`); CI uses
  `vm.mmap_rnd_bits=28` instead.
* TSan engine-group time is highly variable (142–368 s observed against a
  900 s limit) because spin-waiting threads are effectively serialised. A
  timeout under TSan should be read together with the watchdog output, not
  taken as a deadlock by default.

## 7. PR #1 review findings (Proofline)

The automated review of PR #1 at `5d0ab70` raised 8 distinct findings,
posted as 10 comments; two were duplicates. Each was checked against the
code. All 8 are valid, and none was rejected. Each one was reproduced (or,
for #4, shown through the production classification code) before it was
fixed, and has its own commit and regression test.

| # | Finding | Reproduction before the fix | Fix | Regression test | Commit |
|---|---|---|---|---|---|
| 1 | `initialize()` retry after a rules-file failure throws | Retry threw `std::invalid_argument` (writer queues appended twice) | Load rules before creating any pipeline object | `testEngineInitializeRetryAfterRulesFailure` | `24ea907` |
| 2 | Checked `close()` can miss an overlapping push | Interleaving: producer publishes and clears its flag between `close()`'s store and load. The property test failed 3/3 runs against the old header | One atomic word updated only by RMWs (in-flight / closing bits); release builds unchanged | `testQueueCloseContractCheckComplete` | `428cf4a` |
| 3 | Whitespace-padded port/CIDR rules silently dropped | `"  8080"` not blocked (v1.0's `std::stoi` accepted it) | Trim ASCII whitespace; non-numeric still rejected | `testRulesWhitespacePaddedPortAndCidr` | `35c3ea4` |
| 4 | Zero-byte PCAP I/O error reported as EOF | `!good() && gcount()==0` with `badbit` set was classified as `END_OF_FILE`. On libstdc++ this also covers mid-header errors (`gcount()` stays 0 when the streambuf throws) | `ReadStatus::IO_ERROR`; `classifyFailedRead()` | `testPcapReadFailureClassification` (real `std::istream` with a throwing streambuf) | `4f77da7` |
| 5 | Benchmark data race on `g_pin.description` | TSan (GCC 11.4) data race 3/3 runs with `--pin 4000,4000` | Mutex around the description | CTest `aegis.benchmark_pin_failure` | `72bb57f` |
| 6 | Pipeline threads inherit the main thread's `--pin` mask (Linux) | With the restore disabled: "restricted CPU affinity (1 of 4 CPUs)" | Save and restore the main thread's affinity before the pipeline benchmark; self-check | CTest `aegis.benchmark_pipeline_after_pin` | `3478064` |
| 7 | Partial thread start-up hangs engine cleanup | Destructor hung after a failure injected at allocation #3 (a worker thread) | Cancel all queues, join started stages, FINISHED, rethrow | `testEnginePartialStartupFailureCleanup` (`std::bad_alloc` injected at every start-up allocation) | `4931e78` |
| 8 | Identical input/output paths truncate the capture | `processFile(x, x)` returned **true** and overwrote the input | Reject `std::filesystem::equivalent` paths before truncating | `testEngineRejectsSameInputAndOutput` (identical path and `dir/./name` alias) | `7d60426` |

Notes:

* #2 corrects the claim in §6.4 that the first contract check was complete.
  Release builds never had the check, so the pipeline's behaviour is
  unchanged; every pipeline `close()` already satisfies the precondition.
* #4 was not reproduced with a real disk error, which cannot be injected
  portably into `std::ifstream`. The test drives the same classification code
  through a `std::istream` whose buffer throws, which sets `badbit` exactly as
  a failed device read does.
* #5 and #6 affect only the benchmark harness with `--pin`. The published
  results in `docs/benchmarks/results/` were run without `--pin`, so they are
  unaffected.
* #7's test needs the replaced `operator new` and is skipped in sanitizer
  builds; it runs in Release and checked builds on every platform.

Test count after these fixes: 38 test functions in 9 CTest groups, plus 3
benchmark CTests. (See §7.1 for the current count.)

Validation of the fixes at `7d60426` (local; the clang and MSVC jobs run in CI):

| Platform / build | Result | Sanitizer reports | Contract violations |
|---|---|---|---|
| Windows 11, MinGW GCC 15.2, Release | 12/12 CTest; 38/38 test functions; 0 build warnings | n/a | off |
| Windows, Release with `AEGIS_QUEUE_CONTRACT_CHECKS=ON` | 12/12 CTest; 38/38 test functions | n/a | 0 unexpected |
| WSL2 Ubuntu 22.04, GCC 11.4, Release | 12/12 CTest (40 s) | n/a | off |
| Linux ASan+UBSan (`-j1`) | 12/12 CTest (39 s) | 0 | 0 |
| Linux TSan (`-j1`, `setarch -R`) | 12/12 CTest (335 s; engine 248 s) | 0 | 0 |

### 7.1 Second review pass (Proofline, at `f3c0683`)

All 8 original threads were verified against the fixes and closed. The
second pass raised 4 new findings. All 4 are valid, and each is fixed in its
own commit.

| # | Finding | Reproduction before the fix | Fix | Regression test | Commit |
|---|---|---|---|---|---|
| N1 | Zero-padded port/CIDR rules dropped by width checks | `"000053"` not blocked (v1.0's `std::stoi` accepted it) | Bounded digit parser; leading zeros accepted | `testRulesWhitespacePaddedPortAndCidr` (extended) | `6a82688` |
| N2 | Output `close()` failure not counted as a write error | Not reproducible portably: needs a filesystem that fails `close()` after a successful flush | Check the stream after `close()` as well | `testEngineEndOfRunWriteErrorFailsRun` (Linux `/dev/full`; guards the end-of-run accounting, also passes on the old code) | `0952de1` |
| N3 | Concurrent benchmark runs share fixed temp PCAP paths | Two concurrent `--only pipeline` runs failed 4 of 5 rounds | Private directory per invocation (`makeUniqueTempDir`) | `testUniqueTempDirsUnderConcurrency`; 0 of 5 concurrent rounds failed after the fix | `5fe2df5` |
| N4 | Unescaped compiler flags in the build-info header | Header with `-DX="a b"` failed to compile (MinGW GCC 15.2) | Escape `\` and `"` before `configure_file` | CTest `aegis.build_info_escaping` | `779d2a8` |

Test count: 40 test functions in 9 CTest groups, plus 4 more CTests
(benchmark smoke, two benchmark affinity tests, build-info escaping): 13
CTests in total.

Validation at `0952de1` (local; clang and MSVC run in CI):

| Platform / build | Result | Sanitizer reports | Contract violations |
|---|---|---|---|
| Windows 11, MinGW GCC 15.2, Release | 13/13 CTest; 40/40 test functions; 0 build warnings | n/a | off |
| Windows, Release with `AEGIS_QUEUE_CONTRACT_CHECKS=ON` | 13/13 CTest; 40/40 test functions | n/a | 0 unexpected |
| WSL2 Ubuntu 22.04, GCC 11.4, Release | 13/13 CTest (44 s) | n/a | off |
| Linux ASan+UBSan (`-j1`) | 13/13 CTest (38 s) | 0 | 0 |
| Linux TSan (`-j1`, `setarch -R`) | 13/13 CTest (246 s; engine 162 s) | 0 | 0 |
