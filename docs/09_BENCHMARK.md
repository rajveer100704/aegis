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
  the run continues unpinned. The pipeline benchmark is never pinned. Before
  it runs, the main thread's original affinity is restored, because on Linux
  the engine's threads would otherwise inherit the single-CPU mask. If its
  threads would still start with fewer CPUs than the original mask, the
  result is marked failed.
* **Environment metadata** (JSON): CPU model, logical CPUs, OS, kernel,
  compiler, flags, build type, git SHA and dirty flag (refreshed at every build;
  the JSON key is `git_dirty_at_configure` for schema compatibility), timer
  source and calibration, measured timer overhead and steady_clock resolution, affinity, UTC timestamp. (The command line is not recorded; it is given with each published result.)

## 4. Results at `b9aaf41` (first measured commit)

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

## 4b. Final commit `8e7e7b6`: re-measurement and comparison

**Runs.** On 2026-12-18 there were three sessions on the same laptop and
toolchain as §4: a fresh Release configure at `8e7e7b6` (clean tree;
`git_sha`/`git_dirty_at_configure` in the JSON confirm it), no pinning, AC
power, and normal desktop background load (other applications running).
Total CPU load sampled every 5 s across all three sessions, the benchmark
included: median 21%, maximum 47%. Commands:

```
aegis_benchmark --warmup 5 --reps 10 --flows 4000 --json …_run1.json --csv …_run1.csv
aegis_benchmark --warmup 5 --reps 10 --flows 4000 --json …_run2.json --csv …_run2.csv
aegis_benchmark --only pipeline --warmup 5 --reps 30 --flows 4000 --json …_pipeline30.json --csv …_pipeline30.csv
```

Files: `docs/benchmarks/results/2026-12-18_win11_mingw-gcc15_8e7e7b6_{run1,run2,pipeline30}.{json,csv,txt}`.
All 23 + 23 + 2 results report `ok`, every `RuleReader` case reports
0 heap allocations per lookup, and the pipeline oracle matched in every
repetition.

**Code under test.** Between `b9aaf41` and `8e7e7b6`, the sources of the rule
manager, packet pool and parser are unchanged. Every queue change is inside
`#if defined(AEGIS_QUEUE_CONTRACT_CHECKS)`, which is off in these builds; the
`#else` branch is the original code. The engine gained diagnostics and
stricter success accounting, which only run after the pipeline has finished.
**The benchmarked Release hot paths are therefore source-identical**, and
any difference below reflects the measurement environment, not the code.

**Classification rule**, fixed before looking at the numbers. Compare each new
session's 95% CI of the mean with the `b9aaf41` CI:

* both overlap → *noise*;
* both lie entirely on the same side → *shift*;
* one overlaps and the other does not → *inconclusive*;
* they lie on opposite sides → *sessions disagree*.

Cells are median [95% CI of the mean]; the median can fall outside the CI of
the mean.

| Benchmark | Unit | `b9aaf41` | `8e7e7b6` session 1 | `8e7e7b6` session 2 | Verdict |
|---|---|---|---|---|---|
| spsc_throughput_u64 | items/s | 89.13 M [71.86 M–98.08 M] | 88.85 M [79.52 M–98.93 M] | 100.18 M [92.32 M–113.09 M] | noise |
| spsc_throughput_packetview | items/s | 16.55 M [14.58 M–19.40 M] | 17.86 M [14.84 M–20.53 M] | 15.39 M [14.08 M–17.72 M] | noise |
| spsc_push_latency_contended | ns/op | 60.1 [59.2–73.0] | 60.1 [56.5–75.8] | 70.1 [60.6–77.7] | noise |
| spsc_pop_latency_contended | ns/op | 60.1 [51.2–69.1] | 60.1 [53.8–76.5] | 50.1 [50.4–57.8] | noise |
| spsc_push_pop_uncontended | ns/op | 2.71 [2.62–2.75] | 1.71 [1.49–2.41] | 2.02 [1.63–2.33] | shift ↑ (better) |
| pool_acquire_release_cycle | ns/cycle | 14.4 [13.0–15.2] | 10.4 [10.0–13.1] | 14.6 [12.3–20.9] | noise |
| pool_batch_acquire_release | ns/cycle | 26.0 [23.1–28.1] | 20.9 [19.6–22.2] | 37.3 [32.3–43.8] | inconclusive (sessions disagree) |
| parser_tcp_syn | ns/packet | 43.9 [42.8–50.5] | 44.2 [41.8–50.3] | 45.8 [43.7–48.6] | noise |
| parser_tls_client_hello | ns/packet | 48.4 [46.6–50.7] | 44.5 [42.1–50.4] | 47.5 [43.4–49.9] | noise |
| parser_http_get | ns/packet | 47.0 [43.2–49.9] | 48.4 [45.0–51.5] | 48.3 [45.4–50.2] | noise |
| parser_dns_query | ns/packet | 50.3 [49.0–52.3] | 52.2 [49.4–54.6] | 49.8 [47.7–52.3] | noise |
| rules_reader_check_allow_long_domain | ns/lookup | 365 [336–400] | 366 [332–397] | 273 [266–308] | inconclusive |
| rules_shouldBlock_allow_long_domain | ns/lookup | 371 [344–415] | 410 [363–442] | 298 [285–330] | inconclusive |
| rules_reader_check_block_exact_ip | ns/lookup | 22.4 [21.9–23.0] | 24.2 [23.1–24.4] | 21.3 [21.1–22.3] | inconclusive |
| rules_shouldBlock_block_exact_ip | ns/lookup | 351 [348–383] | 533 [461–576] | 364 [353–411] | inconclusive |
| rules_reader_check_block_cidr | ns/lookup | 23.1 [23.0–23.4] | 26.3 [24.7–31.9] | 25.7 [24.7–29.0] | shift ↓ (worse) |
| rules_shouldBlock_block_cidr | ns/lookup | 388 [378–430] | 499 [464–536] | 405 [384–432] | inconclusive |
| rules_reader_check_block_exact_domain | ns/lookup | 171 [138–183] | 186 [170–201] | 141 [130–164] | noise |
| rules_shouldBlock_block_exact_domain | ns/lookup | 345 [301–364] | 276 [267–303] | 275 [261–300] | inconclusive |
| rules_reader_check_block_wildcard_domain | ns/lookup | 664 [628–689] | 685 [665–695] | 520 [515–558] | inconclusive |
| rules_shouldBlock_block_wildcard_domain | ns/lookup | 859 [821–899] | 847 [811–885] | 689 [664–711] | inconclusive |
| pcap_read_parse_only | packets/s | 1.73 M [1.65 M–2.12 M] | 2.39 M [2.11 M–2.50 M] | 2.27 M [2.10 M–2.42 M] | noise |

**Reading the verdicts.**

* No result is an improvement or regression caused by code, because the code
  is identical.
* The two "shift" verdicts (uncontended SPSC push+pop faster, `RuleReader` CIDR
  check about 3 ns slower) are consistent between today's sessions. They
  differ from the earlier session, so they reflect a change in machine state
  between sessions (for example clock or boost behaviour, or background load).
  This shows that the classification rule alone cannot separate environment
  from code.
* Several cases differ by 15–50% between two back-to-back sessions of the same
  binary, for example `rules_shouldBlock_block_exact_ip` at 533 vs 364 ns. On
  this machine, differences smaller than that should not be interpreted.
* Contended SPSC per-operation percentiles were stable in all three sessions:
  p50 50–60 ns and p99 150–220 ns for both operations; p99.9 461–561 ns
  (push) and 170–230 ns (pop). All include the ≈ 40 ns timer overhead and are
  upper bounds on the operation cost.

**Pipeline (`pipeline_end_to_end`, 1 LB × 2 workers, 53,884 packets).**

| Session | Reps | Median | 95% CI of mean | Min – max of repetitions | CV |
|---|---|---|---|---|---|
| `b9aaf41` | 10 | 336 k/s | 252 k – 793 k | 152 k – 970 k | 0.72 |
| `8e7e7b6` session 1 | 10 | 411 k/s | 162 k – 775 k | 43 k – 1.19 M | 0.91 |
| `8e7e7b6` session 2 | 10 | 32 k/s | 15 k – 59 k | 7 k – 93 k | 0.83 |
| `8e7e7b6` pipeline-only | 30 | 200 k/s | 197 k – 484 k | 10 k – 1.17 M | 1.13 |

Individual repetitions span more than two orders of magnitude, while every
repetition produced identical, oracle-verified output. With five spin-waiting
threads (64 × `pause`, then `yield`) sharing a desktop CPU with other
applications, throughput is dominated by how the OS schedules those threads:
the fastest repetitions reach about 1 M packets/s, while others in the same
session run 10–100× slower. **The pipeline result is inconclusive.** No throughput claim, improvement or regression is made. A
meaningful end-to-end figure needs pinned threads on otherwise idle cores
(`--pin` covers only the microbenchmarks), more repetitions, and ideally
blocking waits instead of spinning.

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
