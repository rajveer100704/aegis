#ifndef LOAD_BALANCER_H
#define LOAD_BALANCER_H

#include "types.h"
#include "packet_view.h"
#include "lock_free_queue.h"
#include <thread>
#include <vector>
#include <atomic>
#include <memory>

namespace Aegis {

class LoadBalancer {
public:
    LoadBalancer(int lb_id, 
                 std::vector<LockFreeSPSCQueue<PacketView, 8192>*> worker_queues,
                 int worker_start_id);
    
    ~LoadBalancer();

    // Start the LB thread
    void start();
    
    // Stop the LB thread
    void stop();
    
    // Get input queue for reader to push packets
    [[nodiscard]] LockFreeSPSCQueue<PacketView, 8192>& getInputQueue() noexcept { return input_queue_; }
    
    struct LBStats {
        uint64_t packets_received;
        uint64_t packets_dispatched;
        std::vector<uint64_t> per_worker_packets;
    };
    
    [[nodiscard]] LBStats getStats() const noexcept;
    [[nodiscard]] int getId() const noexcept { return lb_id_; }
    [[nodiscard]] bool isRunning() const noexcept { return running_.load(std::memory_order_acquire); }

private:
    int lb_id_;
    int worker_start_id_;
    int num_workers_;
    
    // Input queue from Ingestion Reader
    LockFreeSPSCQueue<PacketView, 8192> input_queue_;
    
    // Output queues to Worker Cores
    std::vector<LockFreeSPSCQueue<PacketView, 8192>*> worker_queues_;
    
    // Statistics
    std::atomic<uint64_t> packets_received_{0};
    std::atomic<uint64_t> packets_dispatched_{0};
    std::vector<uint64_t> per_worker_counts_;
    
    // Thread control
    std::atomic<bool> running_{false};
    std::thread thread_;
    
    void run();
    
    // Determine target Worker Core based on 5-tuple hash
    int selectWorker(const FiveTuple& tuple) noexcept;
};

class LBManager {
public:
    LBManager(int num_lbs, int workers_per_lb,
              std::vector<LockFreeSPSCQueue<PacketView, 8192>*> worker_queues);
    
    ~LBManager() = default;
    
    void startAll();
    void stopAll();
    
    [[nodiscard]] LoadBalancer& getLBForPacket(const FiveTuple& tuple) noexcept;
    [[nodiscard]] LoadBalancer& getLB(int id) noexcept { return *lbs_[id]; }
    [[nodiscard]] int getNumLBs() const noexcept { return static_cast<int>(lbs_.size()); }
    
    struct AggregatedStats {
        uint64_t total_received;
        uint64_t total_dispatched;
    };
    
    [[nodiscard]] AggregatedStats getAggregatedStats() const noexcept;

private:
    std::vector<std::unique_ptr<LoadBalancer>> lbs_;
    int workers_per_lb_;
};

} // namespace Aegis

#endif // LOAD_BALANCER_H
