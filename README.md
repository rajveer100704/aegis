# Aegis: High-Performance Zero-Copy Packet Processing Framework

[![C++17](https://img.shields.io/badge/C%2B%2B-17-blue.svg)](#) [![CMake](https://img.shields.io/badge/CMake-3.16%2B-green.svg)](#) [![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey.svg)](#) [![License](https://img.shields.io/badge/License-MIT-yellow.svg)](#) [![Build Status](https://github.com/rajveer100704/aegis/actions/workflows/ci.yml/badge.svg)](https://github.com/rajveer100704/aegis/actions/workflows/ci.yml)

**Aegis** is a multi-threaded Deep Packet Inspection (DPI) and packet-filtering engine for **offline PCAP replay**, built to explore low-latency techniques (bounded lock-free queues, pre-allocated buffers, flow-affine sharding). It reads a capture, classifies flows (TLS SNI, HTTP Host, DNS), applies IP/CIDR/port/app/domain rules, and writes the allowed packets to a new PCAP. It is an engineering study, not a production firewall: there is no live capture, no IPv6 and no TCP reassembly.

> Not to be confused with other projects named "Aegis" (for example an order-matching engine). This repository is the packet-processing engine only.

---

## Why This Project Exists

Aegis is a systems engineering project exploring low-latency packet processing techniques commonly used in network security, trading infrastructure, and high-performance gateways. The project emphasizes deterministic memory management, lock-free concurrency, and cache-efficient data structures over feature completeness.

---

## Design Principles

*   **No Heap Allocation on the Per-Packet Worker Path**: Packet blocks, queue rings and flow tables are pre-allocated. Parsing, flow tracking, rule matching, queue and pool operations perform zero heap allocations in steady state; this is verified by an allocation-counting test, not just asserted. Start-up, rule updates and reporting do allocate ([details](docs/06_MEMORY_ARCHITECTURE.md#5-hot-path-allocation-guarantees-measured)).
*   **Lock-Free SPSC Queues**: Bounded single-producer/single-consumer ring buffers with acquire/release publication, cache-line-separated indices and a graceful `close()` that drains in-flight elements. Every queue in the topology has exactly one producer and one consumer thread ([verified map](docs/05_CONCURRENCY.md#1-queue-topology-verified)).
*   **Zero-Copy Packet Parsing**: Designed `PacketView` containing offsets and nested sub-views directly mapping to raw packet header bytes, avoiding string copying.
*   **Flow Affinity**: A direction-independent 5-tuple hash sends both directions of a connection to the same worker, so each worker owns its flows with no cross-thread locking.
*   **Ordered, Lossless Shutdown**: Close propagates reader → load balancers → workers → writer; every packet read is either written, counted as dropped, or counted as a parse error, and each buffer is released exactly once (checked after every engine test).
*   **Reproducible Benchmarks**: Warm-up, repetitions, 95% confidence intervals, TSC-timed per-operation latency and environment metadata, with JSON/CSV output.

---

## Architecture Overview

```
               [ Ingest / PCAP Reader ]
                           │
                 Lock-Free SPSC Queue
                           │
                   [ Load Balancer ]
                           │
             ┌─────────────┴─────────────┐
             │                           │
    Lock-Free SPSC              Lock-Free SPSC
             │                           │
      [ Worker Core 0 ]           [ Worker Core N ]
             │                           │
    Lock-Free SPSC              Lock-Free SPSC
             └─────────────┬─────────────┘
                           │
                    [ Polling Writer ]
                           │
                   [ Output PCAP / File ]
```

The pipeline operates as a set of decoupled execution stages connected by ring buffers:
1. **Ingest / PCAP Reader**: Reads packets from a PCAP file into pre-allocated pool blocks (the pool's only acquirer).
2. **Load Balancer**: Dispatches each packet to a worker in its slice using a symmetric 5-tuple hash.
3. **Worker Cores**: Classify flow protocols (DNS, TLS, HTTP) using zero-copy matching, evaluate access control policies (IP lists, CIDR blocks, wildcard domains), and track flows bidirectionally.
4. **Polling Writer**: Polls all worker output queues round-robin, writes FORWARD packets, counts DROP packets, and releases every block (the single release point).

---

## Quick Start

```bash
# Clone the repository
git clone https://github.com/rajveer100704/aegis.git
cd aegis

# Configure the build in Release mode
cmake -B build -DCMAKE_BUILD_TYPE=Release

# Compile all targets (aegis_tests, aegis_benchmark)
cmake --build build --config Release

# Run the unit and pipeline integration tests
# Windows:
build\Release\aegis_tests.exe
# Linux/macOS:
./build/aegis_tests

# Run the performance microbenchmarks
# Windows:
build\Release\aegis_benchmark.exe
# Linux/macOS:
./build/aegis_benchmark
```

---

## Engineering Highlights

*   **Preallocated Memory Pools**: Reuses contiguous byte arrays to eliminate `malloc`/`free` overhead.
*   **Copy-on-Write Rules**: Rule updates publish a new immutable table; workers detect it through a version counter (one acquire load per packet) and match with allocation-free `string_view` lookups. The `std::atomic_load/store(shared_ptr)` used for publication is *not* lock-free on common standard libraries, so it is kept off the per-packet path.
*   **Cache-Friendly Design**: Explicit cache line alignment preventing false sharing between producer and consumer threads.
*   **Zero-Copy Parsing**: Inline extraction of SNI and DNS hostname metadata from protocol byte slices.

---

## Project Structure

```
Aegis/
├── include/                    # Header files
│   ├── lock_free_queue.h      # Bounded, cache-aligned SPSC queue
│   ├── packet_pool.h          # Preallocated block memory pool
│   ├── packet_view.h          # Zero-copy packet descriptor
│   ├── packet_parser.h        # Network header parser
│   ├── connection_tracker.h   # Flat bidirectional connection map
│   ├── rule_manager.h         # Copy-on-write IP/CIDR/port/app/domain rules
│   ├── load_balancer.h        # Flow-consistent load balancer
│   ├── fast_path.h            # Worker Core (Packet Processing Worker) declarations
│   └── dpi_engine.h           # Core orchestration engine
│
├── src/                        # Core source implementations
│   ├── packet_pool.cpp
│   ├── packet_parser.cpp
│   ├── connection_tracker.cpp
│   ├── rule_manager.cpp
│   ├── load_balancer.cpp
│   ├── fast_path.cpp          # Worker Core (Packet Processing Worker) loop
│   ├── dpi_engine.cpp
│   └── pcap_reader.cpp
│
└── tests/                      # Validation & Performance suites
    ├── aegis_tests.cpp        # Unit, concurrency and end-to-end tests (CTest groups)
    ├── test_support.h         # Synthetic PCAP corpus with expected outcomes
    ├── alloc_counter.*        # operator new counting for allocation tests
    ├── aegis_benchmark.cpp    # Benchmark suite (JSON/CSV output)
    └── bench_env.*            # Timing, statistics, environment capture
```

---

## Building and Running

Aegis uses **CMake** to configure cross-platform, optimized builds.

### Compilation Steps

```bash
# Configure build directory
cmake -B build -DCMAKE_BUILD_TYPE=Release

# Compile all targets
cmake --build build --config Release
```

### Running the Test Suite

```bash
ctest --test-dir build -C Release --output-on-failure
# or a single group: build/aegis_tests queue|pool|parser|tracker|rules|dispatch|worker|engine|alloc
```

The suite has 40 test functions in 9 CTest groups, plus four more CTests: a benchmark smoke test, two benchmark affinity regression tests, and a build-info escaping test. They cover:

* queue close/cancel/drain semantics, a 10-million-item concurrent transfer, and a racing check that every `close()` overlapping a push is reported;
* pool misuse detection;
* end-to-end runs over a synthetic corpus whose per-packet outcome is known (6 LB×worker topologies, checked for no loss, no duplicates and no unexpected packets);
* backpressure beyond queue capacity;
* missing, corrupt, truncated and unreadable input, input that is also the output, and write errors at the end of a run;
* `stop()` during ingestion, repeated runs, `initialize()` retry, and cleanup after a thread-creation failure at every start-up step;
* zero allocations on the hot path.

### Sanitizer builds

```bash
cmake -B build-asan -DCMAKE_BUILD_TYPE=RelWithDebInfo -DAEGIS_SANITIZER=asan-ubsan && cmake --build build-asan -j2
cmake -B build-tsan -DCMAKE_BUILD_TYPE=RelWithDebInfo -DAEGIS_SANITIZER=tsan       && cmake --build build-tsan -j1
ctest --test-dir build-asan --output-on-failure
setarch x86_64 -R ctest --test-dir build-tsan --output-on-failure   # TSan on kernels with high mmap ASLR entropy
```

Sanitizer builds also enable `AEGIS_QUEUE_CONTRACT_CHECKS`, which reports any SPSC `close()` that overlaps an in-progress push (see [05_CONCURRENCY.md](docs/05_CONCURRENCY.md#close-and-cancel-semantics)). For current validation results and known limitations (including an unreproduced TSan stall), see [the audit note](docs/AUDIT_2026-12_LIFECYCLE.md#6-follow-up-tsan-stall-investigation-and-close-contract). The MSVC configuration runs in CI only and has not been validated locally.

### Running the Benchmark Suite

```bash
build/aegis_benchmark                                   # defaults: 5 warm-up + 10 measured repetitions
build/aegis_benchmark --json results.json --csv results.csv --pin 2,4
build/aegis_benchmark --quick                           # smoke run, not for reporting
build/aegis_benchmark --help
```

---

## Benchmark Results & Methodology

Full methodology, environment and raw data: [docs/09_BENCHMARK.md](docs/09_BENCHMARK.md) and [`docs/benchmarks/results/`](docs/benchmarks/results/). The numbers below are microbenchmarks of individual components on one laptop. They are **not** end-to-end packet latency and **not** line-rate network throughput.

**Measurements**: AMD Ryzen 5 7530U, Windows 11 (build 26100), MinGW-w64 GCC 15.2.0, `-O3 -march=native`, no CPU pinning, normal desktop background load. Each session is 5 warm-up + 10 measured repetitions. The figures are medians; the 95% CIs are in [docs/09_BENCHMARK.md](docs/09_BENCHMARK.md). The final commit `8e7e7b6` was measured in two independent sessions. Between `b9aaf41` and `8e7e7b6` the Release code on these benchmarked paths is identical.

| Benchmark | `b9aaf41` | `8e7e7b6` session 1 | `8e7e7b6` session 2 |
| :--- | ---: | ---: | ---: |
| SPSC throughput, 8-byte items, 2 threads (M items/s) | 89.1 | 88.9 | 100.2 |
| SPSC throughput, 128-byte `PacketView`, 2 threads (M items/s) | 16.5 | 17.9 | 15.4 |
| SPSC push, successful op only, contended, p50 / p99 (ns, incl. ≈ 40 ns timer overhead) | 60 / 210 | 60 / 150 | 60 / 220 |
| SPSC push+pop, single thread (ns/op) | 2.7 | 1.7 | 2.0 |
| Pool acquire+release (ns) | 14.4 | 10.4 | 14.7 |
| Parser, TLS ClientHello (ns/packet) | 48.4 | 44.5 | 47.5 |
| Rule check (`RuleReader`), CIDR hit (ns) | 23.1 | 26.3 | 25.7 |
| Rule check, allowed 47-char domain, 1000 exact + 50 wildcard rules (ns) | 365 | 366 | 273 |
| PCAP read+parse, single thread, file in OS cache (M packets/s) | 1.73 | 2.39 | 2.27 |

Differences of this size also appear between the two back-to-back sessions of identical code, so none of them is evidence of an improvement or a regression.

**Offline replay pipeline** (1 LB × 2 workers = 5 spin-waiting threads; 53,884 packets including file read and write): individual repetitions ranged from **7 k to 1.19 M packets/s** across 50 repetitions in three sessions. A 30-repetition run gave a median of 200 k packets/s (95% CI of the mean: 197 k – 484 k). The output was identical and correct in every repetition. On this machine, the end-to-end figure is dominated by OS scheduling of the spinning threads, so it is **not** a meaningful single throughput number and must not be used to compare changes.

**Historical (v1.0 README, MSVC 2022, earlier harness)**: SPSC 16.03 M ops/s, pool 11.08 ns, parser 74.80 ns. These figures came from single runs with no repetitions or confidence intervals, and the old "latency" included time spent waiting on the queue. They are not directly comparable with the table above.

---

## Versioned Roadmap (Future Work)

*   **Version 1.1: SIMD Packet Parser**: Accelerate header parsing and substring matching using AVX2/AVX-512 vectorization.
*   **Version 1.2: Dynamic Plugin API**: Support registering custom L7 protocol analyzer blocks dynamically.
*   **Version 1.3: QUIC & UDP Support**: Classification and tracking of encrypted QUIC/HTTP3 flow handshakes.
*   **Version 2.0: Kernel Bypass (AF_XDP / DPDK)**: Feed the packet buffer pool directly from raw network interfaces, bypassing OS kernel context switches and leveraging NUMA node pinning.

---

## Deep-Dive Documentation

For advanced systems design summaries, refer to the following documents:
*   [DPI & Networking Tutorial](docs/00_TUTORIAL.md) - Fundamental concepts & packet journeys
*   [Architecture Design](docs/03_ARCHITECTURE.md) - Pipeline & synchronization details
*   [Memory Architecture](docs/06_MEMORY_ARCHITECTURE.md) - Buffer preallocation details
*   [Concurrency Model](docs/05_CONCURRENCY.md) - Queue contract, memory ordering, shutdown protocol
*   [Benchmark Methodology](docs/09_BENCHMARK.md) - How numbers are produced, and the current results
*   [2026-12 Audit](docs/AUDIT_2026-12_LIFECYCLE.md) - Defects found in v1.0 and how they were fixed
*   [Optimization Log](docs/15_OPTIMIZATION_LOG.md) - Log of optimization phases
*   [Complexity Analysis](docs/16_COMPLEXITY_TABLE.md) - Time/space complexity metrics
*   [Interview Appendix](docs/12_INTERVIEW_APPENDIX.md) - Systems engineering interview notes

---

## Repository Guide
```
README.md (Overview & Quickstart)
   │
   ├──► docs/03_ARCHITECTURE.md (Pipeline & Thread Sync)
   │       └──► docs/05_CONCURRENCY.md (Lock-Free Queues)
   │       └──► docs/06_MEMORY_ARCHITECTURE.md (Block Pools)
   │
   ├──► docs/00_TUTORIAL.md (DPI & Networking Tutorial)
   │
   ├──► docs/adr/ (Architecture Decision Records)
   │
   └──► src/ & tests/ (Implementation & Benchmarks)
```
