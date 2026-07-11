# Changelog

All notable changes to the Aegis project will be documented in this file.

---

## [1.0.0] - 2026-07-11

### Initial Release of Aegis Packet Framework

This is the initial public release of **Aegis** (v1.0.0), a high-performance, low-latency zero-copy packet processing and Deep Packet Inspection (DPI) framework. 

Aegis is inspired by the systems engineering and architectural patterns commonly deployed in production-grade network security gateways and quantitative trading execution infrastructure.

#### Added
- **Core Pipeline Architecture**: Multi-threaded stage processing design (Ingest -> Load Balancer -> Workers -> Writer).
- **Lock-Free Concurrency**: Bounded, CPU cache-aligned (`alignas(64)`) Single-Producer Single-Consumer (`LockFreeSPSCQueue`) structures for thread communication.
- **Zero-Copy Parser**: `PacketView` offsets map directly to raw network byte buffers to avoid string copy or object instantiation overhead.
- **Deterministic Memory Pools**: `PacketBufferPool` preallocates contiguous block memory to achieve O(1) buffer acquisition and release times.
- **Consistent Flow Affinity**: 5-tuple consistent hashing on connection elements to pin packet flows to dedicated processing threads.
- **RCU Rule Engine**: Thread-safe wildcard domain and subnet rule queries using atomic `std::shared_ptr` swaps (Read-Copy-Update).
- **L7 Protocol Identification**: Integrated zero-copy SNI (Server Name Indication) parser and DNS query hostname extractor.
- **Cross-Platform CI**: Automated builds and test runs on Linux (GCC/Clang) and Windows (MSVC) via GitHub Actions.
- **Design Documentation**: Extensive systems design documentation (PRD, TRD, ADRs, state machines, trade-offs, risk register, optimization journal).

#### Performance Results (AMD Ryzen 5 7530U @ MSVC 2022)
- **Lock-Free SPSC Queue**: ~17 million push/pop ops/sec with an average latency of ~57 ns.
- **Packet Buffer Pool**: ~104 million acquire/release cycles/sec with an average latency of ~9.5 ns.
- **Zero-Copy Parser**: ~18 million packets/sec parsed with an average latency of ~52 ns/packet.

> [!NOTE]
> These results are representative component-level microbenchmarks collected on the development machine. They should not be interpreted as end-to-end engine throughput and may vary across hardware, compiler, and operating system configurations.

#### Known Limitations
- **PCAP Ingest**: The framework is currently designed to read from PCAP capture files for testing and offline analysis rather than raw network interfaces (sockets).
- **Static Capacities**: All buffer pools and lock-free queues use compile-time bounded limits to guarantee predictable latencies and avoid runtime memory resizing.
- **Basic L7 Parsing**: DPI parsing focuses heavily on HTTP headers, TLS handshake SNI fields, and DNS queries. Broad L7 protocol parsing is not yet supported.

#### Future Roadmap
- **v1.1: SIMD Packet Parser**: Accelerate string match and header decoding routines using AVX2 / AVX-512 vectorization.
- **v1.2: Dynamic Plugin API**: Support compiling and loading custom L7 protocol filters dynamically at runtime.
- **v1.3: QUIC & UDP Support**: Extend the consistent hashing and tracking core to support UDP-based protocol handshakes.
- **v2.0: Kernel Bypass Integration**: Direct packet capture via AF_XDP or DPDK to bypass OS network stacks entirely, complemented by NUMA node pinning.
