# Architecture & Concurrency Model: Aegis Packet Engine

## 1. System Topology
The system leverages a lock-free pipeline architecture designed for multi-core CPUs. In a high-throughput systems design, we isolate responsibilities to prevent cache trashing and lock contention.

```
                  +-----------------------+
                  |  Ingestion / Reader   |
                  +-----------+-----------+
                              | (Reads packet into Pool Buffer)
                              | (Assigns index)
                              v
                  +-----------+-----------+
                  |     Load Balancer     |
                  +-----/     |     \-----+
                       /      |      \
     (Hash % Workers) /       |       \ (SPSC Queues)
                     v        v        v
                  +----+    +----+    +----+
                  |FP0 |    |FP1 |    |FPk | (Fast Path Workers)
                  +--+-+    +--+-+    +--+-+
                     |         |         |
                     |         |         | (Private SPSC Queues)
                     v         v         v
                  +-----------+-----------+
                  |   Output Writer / IO  | (Round-Robin Polling)
                  +-----------------------+
```

---

## 2. Component Details

### 2.1 Ingestion / Reader
* **Function:** Reads packets from an offline PCAP file (`PcapReader`). Live capture is not implemented.
* **Details:**
  * `processFile()` opens and validates the input on the calling thread before any pipeline thread starts, so a missing or corrupt file fails fast.
  * The reader thread acquires a free block from `PacketBufferPool` (it is the pool's only consumer), reads the record into it, and parses it into a `PacketView` (offsets into the block, 5-tuple, timestamps).
  * It pushes the `PacketView` to the LB chosen by `flowHash(tuple) % L`.
  * EOF, truncated records, records larger than the 2048-byte block, and stream I/O errors are reported separately (`PcapReader::ReadStatus`). Only a clean end at a record boundary counts as EOF; an I/O error is never treated as EOF, even when no byte was read.

### 2.2 Load Balancer (LB)
* **Function:** Dispatches packets to the workers in its disjoint slice.
* **Details:**
  * Worker index is `(flowHash(tuple) / L) % W`. `flowHash` is direction-independent, so both directions of a connection reach the same worker.
  * Blocking push gives backpressure. When its input is closed and drained, it closes its worker queues.

### 2.3 Fast Path Workers (FP)
* **Function:** Track connection state, classify (TLS SNI, HTTP Host, DNS query) and apply rules.
* **Details:**
  * Each worker owns a private `ConnectionTracker` (flat pre-allocated table, 65,536 flows) and a `RuleReader`.
  * The rule decision is sticky per connection: once a flow is DROP, every later packet of that flow (both directions) is DROP.
  * **Every** packet, FORWARD or DROP, is pushed to the worker's private writer queue together with its final action. Workers never release pool blocks.
  * The per-packet path performs no heap allocation (verified by `aegis_tests alloc`).

### 2.4 Output Writer
* **Function:** Writes FORWARD packets to the output PCAP and releases every block.
* **Details:**
  * Polls all worker-to-writer SPSC queues round-robin (up to 64 packets per queue per pass).
  * Writes FORWARD packets, counts DROP packets, and releases the block of **every** packet exactly once. It is the pool's only producer.
  * Counts write errors (for example a full disk); `processFile()` then returns false.
  * Exits only when every writer queue is closed and drained.

---

## 3. Concurrency & Synchronization Model

See `05_CONCURRENCY.md` for the queue contract, memory ordering and shutdown protocol.

### 3.1 Packet-buffer ownership

| Stage | Owner of the block | Hand-off |
|---|---|---|
| Acquired from pool | reader | — |
| Read + parsed OK | reader | successful push to LB queue |
| In LB queue / LB thread | LB | successful push to worker queue |
| In worker queue / worker thread | worker | successful push to writer queue (FORWARD **and** DROP) |
| In writer queue / writer thread | writer | `releaseBlock()` after write/discard |
| Read failed / EOF / parse failed | reader keeps it as a spare and reuses it for the next read | engine releases the final spare after all joins |
| Write failed | writer | counted in `write_errors`, block still released |
| Shutdown (`stop()`) | unchanged: ingestion stops, everything already read drains through the same path | — |

Accounting is checked after every engine test: `buffers_outstanding == 0`,
`invalid_releases == 0` (double or out-of-range release), `residual_packets == 0`,
`reader_rejected == stage_rejected == 0`
and `packets_read == parse_errors + forwarded + dropped`. `processFile()` itself
returns false if any of these counters is non-zero.

A refused push (possible only if a queue were closed in breach of the close
contract) leaves the packet with the stage that tried to push it. That stage
cannot release the block, because the free list has a single producer, the
writer. The packet is therefore counted (`reader_rejected` / `stage_rejected`)
and its block stays outstanding, which makes the run fail rather than lose
the packet silently.

### 3.2 Threads and core pinning

Thread count is `2 + L + L·W` (reader, L load balancers, L·W workers, writer).
The engine does **not** pin threads. All stages spin-wait, so for stable
results use no more pipeline threads than available cores. The benchmark
supports optional pinning for its microbenchmarks (`--pin`).

### 3.3 Reference counting

`PacketBlock::ref_count` supports `retainBlock()` for multiple logical
holders, but the final release must still happen on the writer thread, because
the free list is SPSC. A release of a block whose count is already zero is
rejected and counted instead of corrupting the free list.
