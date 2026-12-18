# Benchmark Methodology & Results: Aegis Packet Engine

This page covers what `tests/aegis_benchmark.cpp` measures, how, and what it
does **not** measure. Raw results are in `docs/benchmarks/results/` as JSON
(full environment, every repetition, pooled percentiles), CSV, and the console
log.

## 1. Scope and non-goals

* These are **component microbenchmarks** plus one **offline PCAP replay**
  pipeline run on a single machine.
* They are **not** end-to-end packet latency, NIC line-rate, or
  production network throughput. The replay reads from and writes to files,
  usually from the OS page cache.
* Absolute numbers depend on the CPU, OS scheduler, power state and compiler.
  Compare runs only within the same environment. CI runs the suite in
  `--quick` mode to check that it works and that its output is valid, and
  enforces **no** throughput thresholds.

## 2. Benchmarks

| Name | What is timed | Unit |
|---|---|---|
| `spsc_throughput_u64` | 10 M `uint64_t` items through a 64 Ki-slot queue, producer and consumer threads, `tryPush`/`tryPop` with spin retry. Order and sum verified. | items/s |
| `spsc_throughput_packetview` | Same with 128-byte `PacketView` and the pipeline's 8 Ki queue | items/s |
| `spsc_push_latency_contended` / `spsc_pop_latency_contended` | TSC duration of **successful** operations only, while the other thread runs. Waiting (full/empty retries) is counted separately in `extra` and is not part of the latency. Includes timer-pair overhead (reported in `environment.timer_overhead_ns`). | ns/op |
| `spsc_push_pop_uncontended` | push+pop on one thread, batch-timed | ns/op |
| `pool_acquire_release_cycle` / `pool_batch_acquire_release` | `acquireBlock` + `releaseBlock`, single-thread and batches of 256 | ns/cycle |
| `parser_{tcp_syn,tls_client_hello,http_get,dns_query}` | `PacketParser::parse` on a resident frame | ns/packet |
| `rules_reader_check_*` | `RuleReader::check` (worker path), with 1000 exact domains, 50 wildcards, 200 IPs, 20 CIDRs and 1 port. Reports `heap_allocations_per_lookup`. | ns/lookup |
| `rules_shouldBlock_*` | `RuleManager::shouldBlock` (diagnostic path that builds a detail string), for contrast | ns/lookup |
| `pcap_read_parse_only` | `PcapReader` + parser, one thread, reading a generated capture | packets/s |
| `pipeline_end_to_end` | `DPIEngine::processFile` on a generated corpus with known per-packet outcomes, including thread start and join and output writing. The forwarded/dropped/parse-error counts are checked against the oracle and the output file is verified; a mismatch fails the run. | packets/s |

`--quick` reduces sizes for a smoke run. `--only a,b` filters by substring.
`--lbs` / `--workers` / `--flows` set the pipeline topology and corpus size.

## 3. Statistics

* **Warm-up:** 5 repetitions (default) that are run and discarded.
* **Measured:** 10 repetitions (default). For each benchmark the report gives
  min, max, median, mean and sample standard deviation over repetitions, and
  a **95% confidence interval of the mean** using Student's t
  (n−1 degrees of freedom).
* **Per-operation percentiles** (latency benchmarks only): p50/p95/p99/p99.9
  over the pooled samples of all measured repetitions (nearest-rank).
* **Timer:** invariant TSC (checked via CPUID), calibrated against
  `steady_clock` over 200 ms, with `steady_clock` as fallback. Timer
  overhead and clock granularity are measured and reported.
* **Correctness:** every benchmark checks its own result (ordering, sums,
  oracle counts). The process exits 1 if any check fails, and no numbers from
  a failed benchmark are reported as valid.
* **Affinity:** optional `--pin A,B` (`pthread_setaffinity_np` /
  `SetThreadAffinityMask`). A pinning failure is reported in the metadata and
  the run continues unpinned.
* **Environment metadata** (JSON): CPU model, logical CPUs, OS, kernel,
  compiler, flags, build type, git SHA and dirty flag (refreshed at every build;
  the JSON key is `git_dirty_at_configure` for schema compatibility), timer
  source and calibration, measured timer overhead and steady_clock resolution, affinity, UTC timestamp. (The command line is not recorded; it is given with each published result.)

## 4. Current results

**Run:** 2026-12-18, commit `b9aaf41` (clean tree), AMD Ryzen 5 7530U
(6C/12T), Windows 11 build 26100, MinGW-w64 GCC 15.2.0, Release
`-O3 -DNDEBUG -march=native`, invariant TSC (0.501 ns/tick, timer-pair
overhead ≈ 40 ns), no pinning, laptop on AC power with normal background
load. 5 warm-up + 10 measured repetitions. Command:

```
aegis_benchmark --warmup 5 --reps 10 --flows 4000 --json … --csv …
```

| Benchmark | Median | Mean ± sd | 95% CI of mean |
|---|---:|---:|---|
| spsc_throughput_u64 | 89.1 M items/s | 85.0 ± 18.3 M | 71.9 – 98.1 M |
| spsc_throughput_packetview | 16.5 M items/s | 17.0 ± 3.4 M | 14.6 – 19.4 M |
| spsc_push_latency_contended (per-rep median) | 60.1 ns | 66.1 ± 9.7 | 59.2 – 73.0 |
| spsc_pop_latency_contended (per-rep median) | 60.1 ns | 60.1 ± 12.5 | 51.2 – 69.1 |
| spsc_push_pop_uncontended | 2.71 ns/op | 2.68 ± 0.09 | 2.62 – 2.75 |
| pool_acquire_release_cycle | 14.4 ns | 14.1 ± 1.5 | 13.0 – 15.2 |
| pool_batch_acquire_release | 26.0 ns | 25.6 ± 3.5 | 23.1 – 28.1 |
| parser_tcp_syn | 43.9 ns | 46.7 ± 5.4 | 42.8 – 50.5 |
| parser_tls_client_hello | 48.4 ns | 48.6 ± 2.9 | 46.6 – 50.7 |
| parser_http_get | 47.0 ns | 46.5 ± 4.7 | 43.2 – 49.9 |
| parser_dns_query | 50.3 ns | 50.6 ± 2.3 | 49.0 – 52.3 |
| rules_reader_check_block_exact_ip | 22.4 ns | 22.5 ± 0.8 | 21.9 – 23.0 |
| rules_reader_check_block_cidr | 23.1 ns | 23.2 ± 0.3 | 23.0 – 23.4 |
| rules_reader_check_block_exact_domain | 171 ns | 161 ± 31 | 138 – 183 |
| rules_reader_check_allow_long_domain | 365 ns | 368 ± 45 | 336 – 400 |
| rules_reader_check_block_wildcard_domain | 664 ns | 659 ± 42 | 628 – 689 |
| rules_shouldBlock_block_exact_ip (diagnostic) | 351 ns | 365 ± 24 | 348 – 383 |
| pcap_read_parse_only | 1.73 M packets/s | 1.88 ± 0.33 M | 1.65 – 2.12 M |
| pipeline_end_to_end, 1 LB × 2 workers, 53,884 packets | 336 k packets/s | 522 ± 378 k | 252 – 793 k |

Contended latency, pooled percentiles over all measured samples: push
p50 60 ns / p99 210 ns / p99.9 561 ns; pop p50 60 ns / p99 170 ns /
p99.9 200 ns. These include the ≈ 40 ns timer-pair overhead, and the
resolution is one TSC read pair, so treat them as upper bounds on the
operation cost.

All `rules_reader_check_*` cases report 0 heap allocations per lookup.
Wildcard cost is dominated by the linear scan over 50 patterns; the
blocked-wildcard case matches the last pattern.

**Interpretation and caveats**

* The pipeline result is **highly variable** (the CI spans 3×). It runs
  5 spinning threads plus file I/O on a 12-thread laptop with no pinning, and
  each repetition takes only ~0.1–0.2 s. Use it as a smoke-level number, not
  to compare small changes.
* SPSC throughput depends strongly on whether the two threads share a
  physical core. Without pinning, that is decided by the scheduler, which
  explains the 18 M standard deviation.

## 5. Historical results (v1.0, not comparable)

From the v1.0 README (MSVC 2022, Release `/O2`, same CPU family, single run,
no repetitions):

| Component | Throughput | "Average latency" |
|---|---|---|
| SPSC queue | 16.03 M ops/s | 57.79 ns |
| Packet pool | 90.27 M cycles/s | 11.08 ns |
| Parser | 13.37 M packets/s | 74.80 ns |

Baseline re-run of the **v1.0 harness** at commit `9a3540f` during the audit
(MinGW GCC 15.2.0, `-O3 -march=native`, single run): SPSC 11.53 M ops/s,
"latency" avg 87.6 ns with p50/p95/p99 of 100/200/200 ns, pool 8.66 ns/cycle,
parser 38.8 ns/packet.

The v1.0 harness used `high_resolution_clock`, which has a 100 ns step on
this Windows build, and its SPSC "latency" timed whole `push` calls,
including retries while the queue was full. These numbers are therefore not
comparable with section 4 and are kept only for history.

## 6. Before/after for the 2026-12 changes

* **Rule lookup (allocation removal):** measured A/B on Linux with the v1.0
  worker path. See `06_MEMORY_ARCHITECTURE.md` §5; for example, 53 → 0
  allocations and 8,025 → 284 ns for an allowed long domain with 50 wildcard
  rules.
* **Pipeline throughput:** an A/B of v1.0 against the new pipeline
  (20,000 flows, 269,449 packets, 1 × 2, 7 repetitions, WSL2) was
  **inconclusive**: medians of 261 k (v1.0) and 206 k packets/s (new), with
  run-to-run ranges of 128 k–647 k and 22 k–1.1 M. The v1.0 build also
  produced wrong output on every repetition (8,952 packets that its rules
  should have dropped were forwarded). **No throughput improvement or
  regression is claimed.**
