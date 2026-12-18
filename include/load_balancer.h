#ifndef LOAD_BALANCER_H
#define LOAD_BALANCER_H

#include "types.h"
#include "packet_view.h"
#include "lock_free_queue.h"
#include "fast_path.h"
#include <thread>
#include <vector>
#include <atomic>
#include <memory>

namespace Aegis {

// ============================================================================
// LoadBalancer
//
// Consumes one input queue (single producer: the ingestion reader) and is the
// single producer of a DISJOINT slice of worker input queues. LBManager
// partitions the workers so that no worker queue is fed by two load
// balancers, which keeps every queue strictly SPSC.
//
// Dispatch uses the direction-independent flowHash(): both directions of a
// flow reach the same worker. The LB index uses (h % num_lbs) and the worker
// index uses ((h / num_lbs) % workers_per_lb), so the two levels consume
// different parts of the hash and all workers receive traffic.
//
// LIFECYCLE (single-use): start(); run() drains the input until it is closed
// and empty, forwards everything, then closes all of its worker queues;
// stop() closes the input and joins (idempotent).
// ============================================================================
class LoadBalancer {
public:
    LoadBalancer(int lb_id,
                 std::vector<PacketQueue*> worker_queues,
                 int worker_start_id,
                 int num_lbs = 1);

    ~LoadBalancer();

    LoadBalancer(const LoadBalancer&) = delete;
    LoadBalancer& operator=(const LoadBalancer&) = delete;

    void start();
    // Graceful: closes the input queue, then joins after it is drained.
    // PRECONDITION: the input's producer (the reader, or a test thread) has
    // finished pushing and that is ordered before this call.
    void stop();
    void join();

    // Input queue for the reader to push packets into.
    [[nodiscard]] PacketQueue& getInputQueue() noexcept { return input_queue_; }

    struct LBStats {
        uint64_t packets_received;
        uint64_t packets_dispatched;
        uint64_t packets_rejected;
        std::vector<uint64_t> per_worker_packets;
    };

    [[nodiscard]] LBStats getStats() const;
    [[nodiscard]] uint64_t packetsRejected() const noexcept {
        return packets_rejected_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] int getId() const noexcept { return lb_id_; }
    [[nodiscard]] bool isRunning() const noexcept { return running_.load(std::memory_order_acquire); }

    // Local worker index (0..workers-1) chosen for a tuple. Exposed for tests.
    [[nodiscard]] int selectWorker(const FiveTuple& tuple) const noexcept;

private:
    int lb_id_;
    int num_workers_;
    int num_lbs_;

    PacketQueue input_queue_;
    std::vector<PacketQueue*> worker_queues_;

    // Single-writer counters (LB thread), readable from any thread.
    std::atomic<uint64_t> packets_received_{0};
    std::atomic<uint64_t> packets_dispatched_{0};
    std::atomic<uint64_t> packets_rejected_{0};
    std::unique_ptr<std::atomic<uint64_t>[]> per_worker_counts_;

    std::atomic<bool> running_{false};
    bool started_ = false;
    std::thread thread_;

    void run();
};

class LBManager {
public:
    LBManager(int num_lbs, int workers_per_lb,
              std::vector<PacketQueue*> worker_queues);

    ~LBManager() = default;

    void startAll();
    // Closes every LB input queue and joins. Call only after the reader (the
    // producer of those queues) has stopped pushing.
    void stopAll();
    void joinAll();

    [[nodiscard]] LoadBalancer& getLBForPacket(const FiveTuple& tuple) noexcept;
    [[nodiscard]] LoadBalancer& getLB(int id) noexcept { return *lbs_[id]; }
    [[nodiscard]] int getNumLBs() const noexcept { return static_cast<int>(lbs_.size()); }

    struct AggregatedStats {
        uint64_t total_received;
        uint64_t total_dispatched;
    };

    [[nodiscard]] AggregatedStats getAggregatedStats() const;

private:
    std::vector<std::unique_ptr<LoadBalancer>> lbs_;
};

} // namespace Aegis

#endif // LOAD_BALANCER_H
