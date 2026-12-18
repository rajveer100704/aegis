#include "connection_tracker.h"
#include <cstring>
#include <algorithm>
#include <sstream>

namespace Aegis {

ConnectionTracker::ConnectionTracker(int fp_id) {
    (void)fp_id;
    buckets_ = std::make_unique<uint32_t[]>(BucketCount);
    std::fill_n(buckets_.get(), BucketCount, 0xFFFFFFFF);

    nodes_ = std::make_unique<ConnectionNode[]>(MaxConnections);
    free_nodes_ = std::make_unique<uint32_t[]>(MaxConnections);

    for (uint32_t i = 0; i < MaxConnections; ++i) {
        free_nodes_[i] = i;
        nodes_[i].in_use = false;
        nodes_[i].next_idx = 0xFFFFFFFF;
    }
    free_head_ = static_cast<int32_t>(MaxConnections - 1);
}

int32_t ConnectionTracker::allocNode() noexcept {
    if (free_head_ < 0) {
        return -1; // Out of nodes
    }
    return static_cast<int32_t>(free_nodes_[free_head_--]);
}

void ConnectionTracker::freeNode(uint32_t idx) noexcept {
    if (idx >= MaxConnections) return;
    free_head_++;
    free_nodes_[free_head_] = idx;
    nodes_[idx].in_use = false;
    nodes_[idx].next_idx = 0xFFFFFFFF;
}

Connection* ConnectionTracker::getConnection(const FiveTuple& tuple) noexcept {
    // 1. Try forward lookup
    size_t bucket = hashTuple(tuple);
    uint32_t curr = buckets_[bucket];
    while (curr != 0xFFFFFFFF) {
        if (nodes_[curr].in_use && nodes_[curr].key == tuple) {
            return &nodes_[curr].conn;
        }
        curr = nodes_[curr].next_idx;
    }

    // 2. Try reverse lookup (bidirectional flow)
    FiveTuple rev = tuple.reverse();
    bucket = hashTuple(rev);
    curr = buckets_[bucket];
    while (curr != 0xFFFFFFFF) {
        if (nodes_[curr].in_use && nodes_[curr].key == rev) {
            return &nodes_[curr].conn;
        }
        curr = nodes_[curr].next_idx;
    }

    return nullptr;
}

Connection* ConnectionTracker::getOrCreateConnection(const FiveTuple& tuple) noexcept {
    Connection* existing = getConnection(tuple);
    if (existing) {
        return existing;
    }

    int32_t node_idx = allocNode();
    if (node_idx < 0) {
        return nullptr; // Flow table full
    }

    ConnectionNode& node = nodes_[node_idx];
    node.key = tuple;
    node.in_use = true;
    
    // Default initialize the connection POD
    node.conn = Connection();
    node.conn.tuple = tuple;
    node.conn.first_seen = std::chrono::steady_clock::now();
    node.conn.last_seen = node.conn.first_seen;

    // Link into bucket chain
    size_t bucket = hashTuple(tuple);
    node.next_idx = buckets_[bucket];
    buckets_[bucket] = static_cast<uint32_t>(node_idx);

    // Single writer: plain load+store instead of a locked RMW.
    active_count_.store(active_count_.load(std::memory_order_relaxed) + 1, std::memory_order_relaxed);
    total_seen_.store(total_seen_.load(std::memory_order_relaxed) + 1, std::memory_order_relaxed);
    
    return &node.conn;
}

void ConnectionTracker::updateConnection(Connection* conn, size_t packet_size, bool is_outbound) noexcept {
    if (!conn) return;
    conn->last_seen = std::chrono::steady_clock::now();
    if (is_outbound) {
        conn->packets_out++;
        conn->bytes_out += packet_size;
    } else {
        conn->packets_in++;
        conn->bytes_in += packet_size;
    }
}

void ConnectionTracker::classifyConnection(Connection* conn, AppType app, std::string_view sni) noexcept {
    if (!conn) return;
    conn->app_type = app;
    conn->state = ConnectionState::CLASSIFIED;
    if (!sni.empty()) {
        size_t len = std::min(sni.length(), sizeof(conn->sni) - 1);
        std::memcpy(conn->sni, sni.data(), len);
        conn->sni[len] = '\0';
        conn->sni_len = static_cast<uint8_t>(len);
    }
    classified_count_++;
}

void ConnectionTracker::blockConnection(Connection* conn) noexcept {
    if (!conn) return;
    conn->action = PacketAction::DROP;
    conn->state = ConnectionState::BLOCKED;
    blocked_count_++;
}

size_t ConnectionTracker::cleanupStale(std::chrono::seconds timeout) noexcept {
    auto now = std::chrono::steady_clock::now();
    size_t removed = 0;

    for (uint32_t i = 0; i < MaxConnections; ++i) {
        if (!nodes_[i].in_use) continue;

        if (now - nodes_[i].conn.last_seen > timeout) {
            // Unlink from bucket chain
            size_t bucket = hashTuple(nodes_[i].key);
            uint32_t curr = buckets_[bucket];
            uint32_t prev = 0xFFFFFFFF;
            bool unlinked = false;

            while (curr != 0xFFFFFFFF) {
                if (curr == i) {
                    if (prev == 0xFFFFFFFF) {
                        buckets_[bucket] = nodes_[curr].next_idx;
                    } else {
                        nodes_[prev].next_idx = nodes_[curr].next_idx;
                    }
                    unlinked = true;
                    break;
                }
                prev = curr;
                curr = nodes_[curr].next_idx;
            }

            if (unlinked) {
                freeNode(i);
                active_count_.store(active_count_.load(std::memory_order_relaxed) - 1, std::memory_order_relaxed);
                removed++;
            }
        }
    }

    return removed;
}

void ConnectionTracker::clear() noexcept {
    std::fill_n(buckets_.get(), BucketCount, 0xFFFFFFFF);
    for (uint32_t i = 0; i < MaxConnections; ++i) {
        nodes_[i].in_use = false;
        nodes_[i].next_idx = 0xFFFFFFFF;
        free_nodes_[i] = i;
    }
    free_head_ = static_cast<int32_t>(MaxConnections - 1);
    active_count_.store(0, std::memory_order_relaxed);
}

void ConnectionTracker::forEach(std::function<void(const Connection&)> callback) const {
    for (uint32_t i = 0; i < MaxConnections; ++i) {
        if (nodes_[i].in_use) {
            callback(nodes_[i].conn);
        }
    }
}

GlobalConnectionTable::GlobalConnectionTable(size_t num_workers) {
    trackers_.reserve(num_workers);
}

void GlobalConnectionTable::registerTracker(int worker_id, ConnectionTracker* tracker) {
    (void)worker_id;
    trackers_.push_back(tracker);
}

std::string GlobalConnectionTable::generateReport() const {
    size_t total_active = 0;
    size_t total_seen = 0;

    for (const auto* tracker : trackers_) {
        if (tracker) {
            total_active += tracker->getActiveCount();
            total_seen += tracker->getSeenCount();
        }
    }

    std::ostringstream ss;
    ss << "\n--- GLOBAL FLOW TRACKER REPORT ---\n"
       << "  Active Connections : " << total_active << "\n"
       << "  Total Flows Seen   : " << total_seen << "\n";
    return ss.str();
}

} // namespace Aegis
