#include "load_balancer.h"
#include <algorithm>

namespace Aegis {

LoadBalancer::LoadBalancer(int lb_id, 
                           std::vector<LockFreeSPSCQueue<PacketView, 8192>*> worker_queues,
                           int worker_start_id)
    : lb_id_(lb_id), 
      worker_start_id_(worker_start_id), 
      num_workers_(static_cast<int>(worker_queues.size())), 
      worker_queues_(std::move(worker_queues)) {
    per_worker_counts_.resize(num_workers_, 0);
}

LoadBalancer::~LoadBalancer() {
    stop();
}

void LoadBalancer::start() {
    if (running_.load(std::memory_order_acquire)) return;
    running_.store(true, std::memory_order_release);
    thread_ = std::thread(&LoadBalancer::run, this);
}

void LoadBalancer::stop() {
    if (!running_.load(std::memory_order_acquire)) return;
    running_.store(false, std::memory_order_release);
    input_queue_.shutdown();
    if (thread_.joinable()) {
        thread_.join();
    }
}

void LoadBalancer::run() {
    PacketView view;
    while (running_.load(std::memory_order_relaxed)) {
        if (input_queue_.pop(view)) {
            packets_received_.fetch_add(1, std::memory_order_relaxed);
            
            int worker_idx = selectWorker(view.tuple);
            
            // Forward using blocking push for backpressure
            worker_queues_[worker_idx]->blockingPush(view);
            
            packets_dispatched_.fetch_add(1, std::memory_order_relaxed);
            per_worker_counts_[worker_idx]++;
        } else {
            // Spin yield to prevent high CPU utilization when queue is empty
            std::this_thread::yield();
        }
    }
}

int LoadBalancer::selectWorker(const FiveTuple& tuple) noexcept {
    FiveTupleHash hasher;
    return static_cast<int>(hasher(tuple) % static_cast<size_t>(num_workers_));
}

LoadBalancer::LBStats LoadBalancer::getStats() const noexcept {
    LBStats stats;
    stats.packets_received = packets_received_.load(std::memory_order_relaxed);
    stats.packets_dispatched = packets_dispatched_.load(std::memory_order_relaxed);
    stats.per_worker_packets = per_worker_counts_;
    return stats;
}

LBManager::LBManager(int num_lbs, int workers_per_lb,
                     std::vector<LockFreeSPSCQueue<PacketView, 8192>*> worker_queues)
    : workers_per_lb_(workers_per_lb) {
    lbs_.reserve(num_lbs);
    for (int i = 0; i < num_lbs; ++i) {
        std::vector<LockFreeSPSCQueue<PacketView, 8192>*> lb_queues;
        int start = i * workers_per_lb;
        for (int j = 0; j < workers_per_lb; ++j) {
            lb_queues.push_back(worker_queues[start + j]);
        }
        lbs_.push_back(std::make_unique<LoadBalancer>(i, std::move(lb_queues), start));
    }
}

void LBManager::startAll() {
    for (auto& lb : lbs_) {
        lb->start();
    }
}

void LBManager::stopAll() {
    for (auto& lb : lbs_) {
        lb->stop();
    }
}

LoadBalancer& LBManager::getLBForPacket(const FiveTuple& tuple) noexcept {
    FiveTupleHash hasher;
    size_t lb_idx = hasher(tuple) % lbs_.size();
    return *lbs_[lb_idx];
}

LBManager::AggregatedStats LBManager::getAggregatedStats() const noexcept {
    AggregatedStats stats{0, 0};
    for (const auto& lb : lbs_) {
        auto lb_stats = lb->getStats();
        stats.total_received += lb_stats.packets_received;
        stats.total_dispatched += lb_stats.packets_dispatched;
    }
    return stats;
}

} // namespace Aegis
