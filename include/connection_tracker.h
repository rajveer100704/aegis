#ifndef CONNECTION_TRACKER_H
#define CONNECTION_TRACKER_H

#include "types.h"
#include <vector>
#include <chrono>
#include <functional>
#include <array>
#include <memory>
#include <atomic>

namespace Aegis {

struct ConnectionNode {
    FiveTuple key{};
    Connection conn{};
    uint32_t next_idx = 0xFFFFFFFF;
    bool in_use = false;
};

class ConnectionTracker {
public:
    static constexpr size_t MaxConnections = 65536;
    static constexpr size_t BucketCount = 131072; // Power of 2, 50% load factor at max capacity

    explicit ConnectionTracker(int fp_id);
    ~ConnectionTracker() = default;

    // Non-copyable
    ConnectionTracker(const ConnectionTracker&) = delete;
    ConnectionTracker& operator=(const ConnectionTracker&) = delete;

    // Get or create connection entry (returns nullptr if map is full)
    Connection* getOrCreateConnection(const FiveTuple& tuple) noexcept;

    // Get existing connection (returns nullptr if not found)
    Connection* getConnection(const FiveTuple& tuple) noexcept;

    // Update connection with new packet size
    void updateConnection(Connection* conn, size_t packet_size, bool is_outbound) noexcept;

    // Mark connection as classified
    void classifyConnection(Connection* conn, AppType app, std::string_view sni) noexcept;

    // Mark connection as blocked
    void blockConnection(Connection* conn) noexcept;

    // Remove timed-out connections (returns number of connections evicted)
    size_t cleanupStale(std::chrono::seconds timeout) noexcept;

    // Written only by the owning worker thread; safe to read from any thread
    // (relaxed snapshot).
    [[nodiscard]] size_t getActiveCount() const noexcept { return active_count_.load(std::memory_order_relaxed); }
    [[nodiscard]] size_t getSeenCount() const noexcept { return total_seen_.load(std::memory_order_relaxed); }

    void clear() noexcept;

    void forEach(std::function<void(const Connection&)> callback) const;

private:
    // Flat pre-allocated arrays
    std::unique_ptr<uint32_t[]> buckets_; // Size BucketCount
    std::unique_ptr<ConnectionNode[]> nodes_; // Size MaxConnections
    
    // Free list of node indices (stack layout)
    std::unique_ptr<uint32_t[]> free_nodes_; // Size MaxConnections
    int32_t free_head_ = -1;

    std::atomic<size_t> active_count_{0};
    std::atomic<size_t> total_seen_{0};
    size_t classified_count_ = 0;
    size_t blocked_count_ = 0;

    // Helper to calculate bucket index
    [[nodiscard]] size_t hashTuple(const FiveTuple& tuple) const noexcept {
        FiveTupleHash hasher;
        return hasher(tuple) & (BucketCount - 1);
    }

    // Allocate a free node from stack
    int32_t allocNode() noexcept;

    // Free node back to stack
    void freeNode(uint32_t idx) noexcept;
};

// Global table that aggregates stats from all workers (used for CLI report)
class GlobalConnectionTable {
public:
    explicit GlobalConnectionTable(size_t num_workers);
    ~GlobalConnectionTable() = default;

    void registerTracker(int worker_id, ConnectionTracker* tracker);
    [[nodiscard]] std::string generateReport() const;

private:
    std::vector<ConnectionTracker*> trackers_;
};

} // namespace Aegis

#endif // CONNECTION_TRACKER_H
