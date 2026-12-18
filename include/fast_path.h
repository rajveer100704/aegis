#ifndef FAST_PATH_H
#define FAST_PATH_H

#include "types.h"
#include "packet_view.h"
#include "lock_free_queue.h"
#include "connection_tracker.h"
#include "rule_manager.h"
#include <thread>
#include <atomic>
#include <memory>
#include <vector>

namespace Aegis {

using PacketQueue = LockFreeSPSCQueue<PacketView, 8192>;

// Single-writer statistics counter: only the owning thread increments it, so
// a relaxed load+store replaces a locked read-modify-write. Other threads may
// read it at any time (relaxed).
inline void bumpCounter(std::atomic<uint64_t>& c, uint64_t n = 1) noexcept {
    c.store(c.load(std::memory_order_relaxed) + n, std::memory_order_relaxed);
}

// ============================================================================
// PacketWorker
//
// Owns one input queue (single producer: its load balancer) and is the single
// producer of one output queue (single consumer: the output writer).
//
// LIFECYCLE (single-use)
//   start()  - spawns the thread. Calling it again is a no-op.
//   run()    - pops until the input queue is closed AND drained, processes and
//              forwards every packet (FORWARD and DROP alike) to the output
//              queue, then closes the output queue. A packet that has been
//              popped is always pushed downstream; blockingPush only fails if
//              someone other than this worker closed the output queue, which
//              the pipeline never does (counted in output_rejected).
//   stop()   - closes the input queue (graceful: queued packets are still
//              processed) and joins. Idempotent. Must only be called once the
//              upstream producer has stopped pushing (see DPIEngine).
// ============================================================================
class PacketWorker {
public:
    PacketWorker(int worker_id,
                 RuleManager* rule_manager,
                 PacketQueue* output_queue);

    ~PacketWorker();

    PacketWorker(const PacketWorker&) = delete;
    PacketWorker& operator=(const PacketWorker&) = delete;

    void start();
    // Graceful: closes the input queue, then joins after it is drained.
    // PRECONDITION: the input's producer (the owning load balancer, or a test
    // thread) has finished pushing and that is ordered before this call (e.g.
    // it was joined). Stop upstream stages first.
    void stop();
    void join();

    [[nodiscard]] PacketQueue& getInputQueue() noexcept { return input_queue_; }
    [[nodiscard]] ConnectionTracker& getConnectionTracker() noexcept { return conn_tracker_; }

    struct WorkerStats {
        uint64_t packets_processed;
        uint64_t packets_forwarded;
        uint64_t packets_dropped;
        uint64_t connections_tracked;
        uint64_t sni_extractions;
        uint64_t output_rejected;
    };

    [[nodiscard]] WorkerStats getStats() const noexcept;
    [[nodiscard]] int getId() const noexcept { return worker_id_; }
    [[nodiscard]] bool isRunning() const noexcept { return running_.load(std::memory_order_acquire); }

private:
    friend struct PacketWorkerTestAccess;

    int worker_id_;
    PacketQueue input_queue_;
    PacketQueue* output_queue_;

    ConnectionTracker conn_tracker_;
    RuleManager* rule_manager_;
    RuleReader rule_reader_;

    std::atomic<uint64_t> packets_processed_{0};
    std::atomic<uint64_t> packets_forwarded_{0};
    std::atomic<uint64_t> packets_dropped_{0};
    std::atomic<uint64_t> sni_extractions_{0};
    std::atomic<uint64_t> output_rejected_{0};

    std::atomic<bool> running_{false};
    bool started_ = false;
    std::thread thread_;

    void run();

    // Core processing pipeline per frame. Allocation-free.
    [[nodiscard]] PacketAction processPacket(PacketView& view) noexcept;
    void inspectPayload(PacketView& view, Connection* conn) noexcept;
};

class WorkerManager {
public:
    WorkerManager(int num_workers, RuleManager* rule_manager,
                  std::vector<PacketQueue*> output_queues);
    ~WorkerManager() = default;

    void startAll();
    // Closes every worker's input queue and joins. Call only after all
    // load balancers feeding these workers have stopped.
    void stopAll();
    // Joins without closing input queues (they are closed by their producers).
    void joinAll();

    [[nodiscard]] PacketWorker& getWorker(int id) noexcept { return *workers_[id]; }
    [[nodiscard]] const PacketWorker& getWorker(int id) const noexcept { return *workers_[id]; }
    [[nodiscard]] PacketQueue& getWorkerQueue(int id) noexcept { return workers_[id]->getInputQueue(); }
    [[nodiscard]] std::vector<PacketQueue*> getQueuePtrs() noexcept;

    [[nodiscard]] int getNumWorkers() const noexcept { return static_cast<int>(workers_.size()); }

    struct AggregatedStats {
        uint64_t total_processed;
        uint64_t total_forwarded;
        uint64_t total_dropped;
        uint64_t total_connections;
    };
    [[nodiscard]] AggregatedStats getAggregatedStats() const noexcept;

private:
    std::vector<std::unique_ptr<PacketWorker>> workers_;
};

} // namespace Aegis

#endif // FAST_PATH_H
