# Aegis: High-Performance Zero-Copy Packet Processing Framework

Welcome to the official documentation site for **Aegis**.

Aegis is a multi-threaded Deep Packet Inspection (DPI) and packet-filtering engine for **offline PCAP replay**, built to study low-latency techniques: bounded lock-free SPSC queues, pre-allocated buffers and flow-affine sharding. It is an engineering study, not a production firewall: there is no live capture, no IPv6 and no TCP reassembly. It is unrelated to other projects named "Aegis" (for example an order-matching engine).

---

## Technical Highlights

*   **No Heap Allocation on the Per-Packet Worker Path**: Packet blocks, queue rings and flow tables are pre-allocated. The steady-state per-packet path is verified allocation-free by a counting test. Start-up, rule updates and reporting do allocate ([details](06_MEMORY_ARCHITECTURE.md#5-hot-path-allocation-guarantees-measured)).
*   **Lock-Free SPSC Queues**: Bounded single-producer/single-consumer ring buffers with acquire/release publication, cache-line-separated indices, and a graceful `close()` whose precondition (close happens-after the last push) is checked in sanitizer builds.
*   **Zero-Copy Packet Parsing**: Designed `PacketView` containing offsets and nested sub-views directly mapping to raw packet header bytes, avoiding string copying.
*   **Flow Affinity**: A direction-independent 5-tuple hash sends both directions of a connection to the same worker, which owns its flows with no cross-thread locking.
*   **Ordered, Lossless Shutdown**: Close propagates reader → load balancers → workers → writer; every pool block is released exactly once, and this is checked after every engine test.
*   **Reproducible Benchmarks**: Warm-up, repetitions, 95% confidence intervals and environment metadata, with JSON/CSV output ([methodology and results](09_BENCHMARK.md)).

---

## Pipeline Architecture

Aegis stages are connected by bounded lock-free ring buffers to pipeline packet ingestion and analysis without mutex contention:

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

---

## Documentation Quick Links

### Getting Started
- **[Windows Setup Guide](WINDOWS_SETUP.md)**: Compile and verify Aegis using MSVC and CMake on Windows.
- **[DPI & Networking Tutorial](00_TUTORIAL.md)**: Fundamental networking concepts, header parsing details, and packet journeys.

### Core Design Specifications
- **[Architecture Design](03_ARCHITECTURE.md)**: Pipeline orchestrations, thread models, and synchronization details.
- **[Memory Architecture](06_MEMORY_ARCHITECTURE.md)**: Cache-friendly contiguous pool buffer pre-allocations.
- **[Concurrency Model](05_CONCURRENCY.md)**: Queue topology, memory ordering, close/cancel contract, shutdown protocol.
- **[Rule Engine & State](08_RULE_ENGINE.md)**: Copy-on-write IP/CIDR/port/app/domain rules and the per-worker rule reader.
- **[2026-12 Lifecycle Audit](AUDIT_2026-12_LIFECYCLE.md)**: Defects found in v1.0, fixes, and validation status.

### Performance & Metrics
- **[Benchmark Methodology](09_BENCHMARK.md)**: Performance measurement details and microbenchmark profiling.
- **[Optimization Log](15_OPTIMIZATION_LOG.md)**: Historical log of compiler, memory, and concurrency optimization phases.
- **[Complexity Analysis](16_COMPLEXITY_TABLE.md)**: Big-O time and space complexity table for hot path operations.

### Developer Reference
- **[Architecture Decision Records (ADR)](adr/0001-ring-buffer.md)**: Chronological catalog of foundational engineering choices.
- **[Coding Standards](10_CODING_STANDARDS.md)**: Modern C++ style guide, error handling guidelines, and compiler warning settings.
- **[Interview Appendix](12_INTERVIEW_APPENDIX.md)**: Systems engineering interview questions and whiteboarding details.
