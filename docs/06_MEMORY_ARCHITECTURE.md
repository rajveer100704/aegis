# Memory Architecture: Aegis Packet Engine

## 1. Allocation Discipline on the Packet Path
In low-latency systems, dynamic memory management (`malloc`, `free`, `new`, `delete`) is kept off the per-packet path. Aegis pre-allocates packet blocks, queue rings and flow tables at initialisation. The guarantee is scoped and measured (section 5): **no heap allocation on the steady-state per-packet worker path and in queue/pool operations**. It is not a claim about the whole application, since start-up, rule updates, reporting and PCAP stream I/O do allocate.

```
       Startup (Heap allocation permitted)
                     │
                     ▼
  +-------------------------------------+
  | PacketBufferPool    FlowEntryPool   |
  | (Flat arrays of pre-allocated blocks|
  +-------------------------------------+
                     │
                     ▼
         Packet Processing Ingestion
  +-------------------------------------+
  | Acquire index -> Parse -> Track     |
  | (No new/malloc, uses indices/views) |
  +-------------------------------------+
                     │
                     ▼
            Packet Reclamation
  +-------------------------------------+
  | Release index back to free list     |
  +-------------------------------------+
```

---

## 2. Pre-allocated Packet Buffer Pool & Memory Mapping
Aegis defines a `PacketBufferPool` that manages a single contiguous block of memory divided into fixed-size segments.

```
Contiguous Buffer Pool (Mapped at startup):
+---------------------------------------------------------------------------------+
| PacketBlock 0      | PacketBlock 1      | PacketBlock 2      | ...              |
| [2048 Bytes]       | [2048 Bytes]       | [2048 Bytes]       |                  |
+--------------------+--------------------+--------------------+------------------+
   ^                    ^
   |                    |
   | (Ref Pointer)      | (Ref Pointer)
   |                    |
+--------------------+  |
| PacketJob 0        |  |
| - block_idx = 0    |  |
| - eth_offset = 0   |  |
| - ip_offset = 14   |  |
+--------------------+  |
                        |
                     +--------------------+
                     | PacketJob 1        |
                     | - block_idx = 1    |
                     | - eth_offset = 0   |
                     | - ip_offset = 14   |
                     +--------------------+
```

### Key Data Structures:
* **Buffer Block:**
  ```cpp
  struct PacketBlock {
      alignas(64) uint8_t data[2048]; // Max MTU sizes fit within 2KB
      std::atomic<uint32_t> ref_count{0}; // Atomic reference count for multi-thread sharing
  };
  ```
* **Free Index Queue:**
  * A `LockFreeSPSCQueue<uint32_t, PoolSize>` holding the indices of free blocks (`0 .. PoolSize-1` at start). It is **SPSC**: the reader is its only consumer (`acquireBlock`) and the writer its only producer (final `releaseBlock`). The reader never releases. Blocks it cannot use (parse failure, EOF) are kept as a spare (see `03_ARCHITECTURE.md` §3.1).
  * Release decrements `ref_count` with a CAS loop (`acq_rel`). It refuses to go below zero, so a double release is counted (`getInvalidReleaseCount()`) instead of pushing a duplicate index, which would hand the same block out twice. The index is pushed when the count reaches zero.
  * Pool size: 65,536 blocks × 2,112 bytes = 138 MB (132 MiB) per `DPIEngine`, allocated once.

---

## 3. Flat Cache-Friendly Flow Table
Rather than using a pointer-heavy node-based hash map (like `std::unordered_map` which does a heap allocation for every insertion), Aegis implements a dense bucket hash table or a flat pre-allocated map.

### Design Choices:
* **Pre-allocated Buckets:**
  ```cpp
  struct FlowNode {
      FiveTuple tuple;
      ConnectionState state;
      AppType app_type;
      std::array<char, 64> sni; // Fixed-size char array instead of std::string
      size_t sni_len;
      uint64_t packets;
      uint64_t bytes;
      uint32_t next_node_idx; // For collision chaining in a flat array
      bool in_use;
  };
  ```
* **Collision Resolution:**
  * Chaining is done via indices pointing to other nodes in the flat `FlowPool` array, ensuring all data is sequentially and contiguously stored in memory. This improves cache-line prefetching.
  * Fast Path threads run with **zero allocation** when tracking new connections. If the table is full (65,536 flows per worker), the packet is forwarded **untracked** and unclassified. There is no LRU eviction; stale entries are only removed by an explicit `cleanupStale()` call, which the engine does not schedule (known limitation).

---

## 4. Avoiding `std::string` Allocations
The original `ParsedPacket` structure uses `std::string src_ip;` and `std::string dest_ip;` to represent parsed IP addresses. This is extremely slow because it requires a heap allocation for the string copy.

### Aegis Representation:
* **IPv4 Address:** `uint32_t` (4 bytes).
* **IPv6 Address:** `std::array<uint8_t, 16>` (16 bytes).
* **MAC Address:** `std::array<uint8_t, 6>` (6 bytes).
* **Formating:** Formatting to human-readable strings (e.g. `192.168.1.1`) is only done during reporting, logging, or CLI output. The core engine passes and matches these fields using raw integer operations.
* **Payload Views:** Parsers expose payload fields via `std::string_view` which points directly into the raw packet buffer block memory.

---

## 5. Hot-path allocation guarantees (measured)

| Path | Heap allocations | Evidence |
|---|---|---|
| `PacketWorker::processPacket` (TLS/HTTP/DNS/plain TCP, allowed and blocked, long names) | **0** per packet in steady state | `aegis_tests alloc`: 16,000 packets plus 4,000 rule lookups → 0 |
| `RuleReader::check`, `RuleManager::checkBlock`, `isDomainBlocked` | **0** | same test; benchmark `heap_allocations_per_lookup` |
| `LockFreeSPSCQueue` push/pop, `PacketBufferPool` acquire/release | **0** (ring allocated in the constructor) | same test pushes and pops every packet |
| `PacketParser::parse`, SNI/Host/DNS extractors | 0 | no allocating calls in the code; covered by the same test |
| `RuleManager::shouldBlock` (diagnostic) | 1 when a matched domain or detail string exceeds the small-string buffer | benchmark `rules_shouldBlock_*` |
| Rule update (`blockDomain` etc.) | copies the table (writer thread) | by design (copy-on-write) |
| First packet after a rule update, per worker | 0 allocations; one `shared_ptr` copy, and the old table may be **freed** on the worker thread if it held the last reference | `aegis_tests alloc` (second scope) |
| Writer `std::ofstream::write` | 0 in steady state (1 MiB stream buffer set up before start) | not separately instrumented |
| Thread start, `processFile` set-up, reporting | allocate | outside the per-packet path |

**Methodology.** `tests/alloc_counter.cpp` replaces the global `operator new`
family (including aligned and nothrow forms) with malloc-based versions that
count into a **thread-local** counter while counting is enabled on that
thread. A sanity check asserts that `new std::string(<50 chars>)` registers
2 allocations: the object, plus the buffer allocated inside the C++ runtime.
On MinGW the test binaries link libstdc++ statically, because allocations made
inside a shared `libstdc++-6.dll` bypass a replaced `operator new`. With the
DLL, the sanity check sees only 1 allocation and the zero result would be
meaningless. Sanitizer builds disable the counter (sanitizers interpose the
allocator), and the test reports that it did not run. Direct `malloc` calls
are not observed.

**Before the fix** (A/B harness, Linux GCC 11.4, `-O3 -march=native`, rule
set of 1000 exact domains, 50 wildcard patterns, 200 IPs and 20 CIDRs; the v1.0
worker path was `std::string tmp(sv); shouldBlock(..., tmp)`):

| Lookup | v1.0 allocations | v1.0 median | new allocations | new median |
|---|---|---|---|---|
| allowed, 47-char domain | 53 | 8,025 ns | 0 | 284 ns |
| allowed, 13-char domain | 50 | 8,230 ns | 0 | 209 ns |
| blocked exact domain | 3 | 314 ns | 0 | 111 ns |
| blocked wildcard (last of 50) | 54 | 7,640 ns | 0 | 588 ns |
| blocked CIDR (no domain) | 0 | 478 ns | 0 | 23 ns |

7 repetitions × 10⁶ lookups each, single thread, WSL2 on an AMD Ryzen 5 7530U.
The v1.0 cost was dominated by copying and lowercasing every wildcard pattern
on every lookup. It scales with the number of patterns, so a rule set with no
wildcards would show a much smaller gap.
