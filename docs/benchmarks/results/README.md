# Benchmark result files

Each run is stored as `<date>_<platform>_<compiler>_<commit>.{json,csv,txt}`:

* `.json`: environment metadata, per-repetition values, summary statistics (95% CI), pooled latency percentiles and correctness flags.
* `.csv`: one row per benchmark with the summary statistics.
* `.txt`: console output of the run.

| File prefix | Command | Notes |
|---|---|---|
| `2026-12-18_win11_mingw-gcc15_b9aaf41` | `aegis_benchmark --warmup 5 --reps 10 --flows 4000 --json … --csv …` | Ryzen 5 7530U laptop, Windows 11, AC power, no pinning, clean tree |
| `2026-12-18_win11_mingw-gcc15_8e7e7b6_run1` | `aegis_benchmark --warmup 5 --reps 10 --flows 4000 --json … --csv …` | Final commit, session 1; same machine and settings; fresh Release configure; desktop background load (CPU load median 21%, max 47%) |
| `2026-12-18_win11_mingw-gcc15_8e7e7b6_run2` | same as run1 | Final commit, session 2, run immediately after session 1 |
| `2026-12-18_win11_mingw-gcc15_8e7e7b6_pipeline30` | `aegis_benchmark --only pipeline --warmup 5 --reps 30 --flows 4000 --json … --csv …` | Final commit, pipeline only, 30 repetitions |

Never edit these files by hand. Add new runs as new files so that historical data stays distinguishable. See `../../09_BENCHMARK.md` for methodology.
