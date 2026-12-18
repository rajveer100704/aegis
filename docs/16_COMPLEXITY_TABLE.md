# Component Complexity Analysis: Aegis

This document details the algorithmic and memory complexity of the core components in the Aegis framework.

---

## 1. Complexity Matrix

| Component | Time Complexity (Average) | Time Complexity (Worst Case) | Space Complexity | Memory Access Patterns |
| :--- | :--- | :--- | :--- | :--- |
| **Ingestion Reader** | $O(1)$ | $O(1)$ | $O(1)$ | Sequential stream read, contiguous writes. |
| **SPSC Queue** | $O(1)$, wait-free try-ops | $O(1)$ | $O(N)$ (fixed size) | Ring buffer; each side caches the other's index, so the shared line is touched only near full/empty. |
| **Packet Parser** | $O(1)$ (header size) | $O(1)$ | $O(1)$ | Zero-copy offsets, direct casts, L1 cache. |
| **Flow Lookup** | $O(1)$ (2 bucket probes: forward + reverse tuple) | $O(C)$ chain length | $O(M)$ (fixed table) | Flat node array with index-chained buckets (131,072 buckets, 65,536 nodes). |
| **IP Matcher** | $O(1)$ exact (hash set) + $O(R_c)$ CIDR scan | $O(R_c)$ | $O(R)$ | `unordered_set` probe, then linear mask/compare over CIDR rules. |
| **Domain Matcher** | $O(K \log D)$ exact + $O(P \cdot K)$ wildcards | same | $O(S)$ (total characters) | Binary search over a sorted `vector<string>` (D exact rules), then a linear scan of P pre-lowercased `*.suffix` patterns. Allocation-free. |
| **Worker rule check** | 1 acquire load + matchers above | + one `shared_ptr` copy after a rule update | $O(1)$ per worker | `RuleReader` re-snapshots only when `version()` changes. |
| **Rule update** | $O(R)$ table copy | $O(R)$ | $O(R)$ transient (two tables) | Copy-on-write under a writer mutex, `atomic_store(shared_ptr)`, version bump. Old table freed by whichever thread drops the last reference. |

---

## 2. Details & Explanations

### 2.1 SPSC Ring Buffer Queue
* **Time Complexity:** Push and Pop execute in constant time, $O(1)$.
* **Space Complexity:** Uses a fixed-size pre-allocated array of capacity $N$. Since $N$ must be a power of 2, modulo operations are replaced by a fast bitwise AND: `index & (N - 1)`.
* **Memory Access:** Head and tail pointers are separated onto different cache lines, ensuring that cache validation signals are only sent when the queue transitions from empty-to-full or vice-versa.

### 2.2 Flat Flow Table (index-chained buckets)
* **Time Complexity:** Average lookup is $O(1)$. A lookup probes the forward tuple's bucket and, if absent, the reversed tuple's bucket. 131,072 buckets for at most 65,536 nodes caps the load factor at 0.5. Worst case is the chain length.
* **Space Complexity:** Pre-allocates memory for the maximum number of tracked connections. Memory allocation size is static.

### 2.3 CIDR Matcher
* **Time Complexity:** A linear scan over the CIDR rules: one AND and one compare per rule, $O(R_c)$. A prefix trie (bounded by 32 steps) is future work for large CIDR sets.
* **Space Complexity:** $O(R)$ where $R$ is the number of subnet rules.

### 2.4 Domain Matcher
* **Time Complexity:** Exact rules use a binary search with `std::string_view` comparisons, $O(K \log D)$. Wildcard rules are checked one by one, $O(P \cdot K)$; measured at about 5–10 ns per pattern on the benchmark machine (see `09_BENCHMARK.md`). A reversed-label suffix trie would make this $O(K)$ and is listed as future work.
* **Space Complexity:** $O(S)$ for the stored strings; no per-lookup allocation.
