#ifndef FAST_PATH_H
#define FAST_PATH_H

#include "types.h"
#include "packet_view.h"
#include "lock_free_queue.h"
#include "connection_tracker.h"
#include <thread>
#include <atomic>
#include <memory>
#include <vector>

namespace Aegis {

class RuleManager;

class PacketWorker {
public:
    PacketWorker(int worker_id,
                 RuleManager* rule_manager,
                 LockFreeSPSCQueue<PacketView, 8192>* output_queue);
    
    ~PacketWorker();

    void start();
    void stop();

    [[nodiscard]] LockFreeSPSCQueue<PacketView, 8192>& getInputQueue() noexcept { return input_queue_; }
    [[nodiscard]] ConnectionTracker& getConnectionTracker() noexcept { return conn_tracker_; }

    struct WorkerStats {
        uint64_t packets_processed;
        uint64_t packets_forwarded;
        uint64_t packets_dropped;
        uint64_t connections_tracked;
        uint64_t sni_extractions;
    };

    [[nodiscard]] WorkerStats getStats() const noexcept;
    [[nodiscard]] int getId() const noexcept { return worker_id_; }
    [[nodiscard]] bool isRunning() const noexcept { return running_.load(std::memory_order_acquire); }

private:
    int worker_id_;
    LockFreeSPSCQueue<PacketView, 8192> input_queue_;
    LockFreeSPSCQueue<PacketView, 8192>* output_queue_;
    
    ConnectionTracker conn_tracker_;
    RuleManager* rule_manager_;

    std::atomic<uint64_t> packets_processed_{0};
    std::atomic<uint64_t> packets_forwarded_{0};
    std::atomic<uint64_t> packets_dropped_{0};
    std::atomic<uint64_t> sni_extractions_{0};

    std::atomic<bool> running_{false};
    std::thread thread_;

    void run();
    
    // Core processing pipeline per frame
    [[nodiscard]] PacketAction processPacket(PacketView& view) noexcept;
    void inspectPayload(PacketView& view, Connection* conn) noexcept;
    [[nodiscard]] bool tryExtractSNI(const PacketView& view, Connection* conn) noexcept;
    [[nodiscard]] bool tryExtractHTTPHost(const PacketView& view, Connection* conn) noexcept;
};

class WorkerManager {
public:
    WorkerManager(int num_workers, RuleManager* rule_manager,
                  std::vector<LockFreeSPSCQueue<PacketView, 8192>*> output_queues);
    ~WorkerManager() = default;

    void startAll();
    void stopAll();

    [[nodiscard]] PacketWorker& getWorker(int id) noexcept { return *workers_[id]; }
    [[nodiscard]] LockFreeSPSCQueue<PacketView, 8192>& getWorkerQueue(int id) noexcept { return workers_[id]->getInputQueue(); }
    [[nodiscard]] std::vector<LockFreeSPSCQueue<PacketView, 8192>*> getQueuePtrs() noexcept;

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
