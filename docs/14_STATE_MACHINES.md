# System State Machines: Aegis Packet Engine

This document defines the lifecycle states and transitions for the key components of the Aegis engine.

---

## 1. TCP Connection / Flow State Machine
Aegis tracks the state of TCP connections to manage flow table allocation and determine when to inspect or sweep connection metadata.

```mermaid
stateDiagram-v2
    [*] --> NEW : SYN Packet Received
    NEW --> ESTABLISHED : SYN-ACK / ACK Packet Seen
    ESTABLISHED --> CLASSIFIED : TLS Client Hello (SNI) / HTTP Host Found
    CLASSIFIED --> TERMINATING : FIN / RST Packet Received
    ESTABLISHED --> TERMINATING : FIN / RST Packet Received
    TERMINATING --> CLOSED : Timeout / Both FINs Seen
    CLOSED --> [*] : Flow Swept / Reclaimed
```

### Transition Descriptions:
* **NEW:** Connection created on the first packet (SYN).
* **ESTABLISHED:** Handshake completed. Payload inspection active.
* **CLASSIFIED:** Application signature (SNI, host, or protocol) determined. Payload inspection halts; packets are forwarded using cache actions.
* **TERMINATING / CLOSED:** Tear-down initiated. Entry scheduled for eviction.

---

## 2. Dynamic Rule Reload Lifecycle (copy-on-write + version counter)
Rules can be updated at runtime without stopping workers. There are no sleeps or epochs: the old table is freed by whichever thread drops the last `shared_ptr` reference to it.

```mermaid
sequenceDiagram
    participant W as Worker (RuleReader)
    participant RM as RuleManager
    participant C as Control thread

    W->>RM: version() (acquire load) == cached → use cached snapshot V1
    C->>RM: lock write_mutex_, copy V1 → V2, modify
    C->>RM: atomic_store(active_rules_, V2)
    C->>RM: version_.fetch_add(1, release)
    W->>RM: version() changed → atomic_load(active_rules_) → snapshot V2
    Note over W: V1 freed when its last holder releases it<br/>(may be this worker: one deallocation per update)
```

---

## 3. Packet Buffer Lifecycle
There is one acquirer (the reader) and one releaser (the writer). Both FORWARD and DROP packets travel to the writer.

```mermaid
stateDiagram-v2
    [*] --> FREE : Engine initialize (contiguous array, all indices on free list)
    FREE --> READER : acquireBlock() (reader thread only)
    READER --> READER : read/parse failed → kept as spare, reused for next read
    READER --> LB_QUEUE : blockingPush succeeded
    LB_QUEUE --> WORKER_QUEUE : LB blockingPush succeeded
    WORKER_QUEUE --> WRITER_QUEUE : worker sets action FORWARD or DROP, blockingPush
    WRITER_QUEUE --> FREE : writer writes (FORWARD) or counts (DROP), then releaseBlock()
    READER --> FREE : after all joins, engine releases the reader's spare
```

A refused push (impossible while the close contract is respected) leaves the
block with the stage that tried to push it. The block is counted in
`reader_rejected`/`stage_rejected`, stays outstanding, and makes
`processFile()` return false.

---

## 4. Stage Thread Lifecycle (LB, worker, writer)

```mermaid
stateDiagram-v2
    [*] --> RUNNING : start() (single use)
    RUNNING --> RUNNING : blockingPop → process → blockingPush downstream
    RUNNING --> DRAINED : blockingPop returns false (input closed by its producer AND empty)
    DRAINED --> CLOSED_DOWNSTREAM : close() own output queue(s) (this stage is their only producer)
    CLOSED_DOWNSTREAM --> [*] : thread exits, joined by waitForCompletion() in topology order
```

The writer has no downstream queue. It exits when every worker queue is
`drained()` (closed by its worker and empty). There is no shutdown flag, no
CPU pinning and no periodic flow sweep in the current implementation.

**Failed start-up.** If creating a stage thread throws (for example
`std::system_error` from `std::thread`), the stages that were never created
would never close their downstream queues, and the started stages would wait
forever. `DPIEngine` therefore cancels every pipeline queue, joins the
started stages through the normal shutdown path, moves to FINISHED and
rethrows. A failure to create the reader thread in `processFile()` takes the
normal shutdown path, because nothing has been pushed yet.

