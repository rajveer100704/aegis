# Benchmark result files

Each run is stored as `<date>_<platform>_<compiler>_<commit>.{json,csv,txt}`:

* `.json`: environment metadata, per-repetition values, summary statistics (95% CI), pooled latency percentiles and correctness flags.
* `.csv`: one row per benchmark with the summary statistics.
* `.txt`: console output of the run.

| File prefix | Command | Notes |
|---|---|---|
| `2026-12-18_win11_mingw-gcc15_b9aaf41` | `aegis_benchmark --warmup 5 --reps 10 --flows 4000 --json … --csv …` | Ryzen 5 7530U laptop, Windows 11, AC power, no pinning, clean tree |

Never edit these files by hand. Add new runs as new files so that historical data stays distinguishable. See `../../09_BENCHMARK.md` for methodology.
