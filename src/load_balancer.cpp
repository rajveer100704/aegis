#include "load_balancer.h"
#include <stdexcept>

namespace Aegis {

LoadBalancer::LoadBalancer(int lb_id,
                           std::vector<PacketQueue*> worker_queues,
                           int worker_start_id,
                           int num_lbs)
    : lb_id_(lb_id),
      num_workers_(static_cast<int>(worker_queues.size())),
      num_lbs_(num_lbs < 1 ? 1 : num_lbs),
      worker_queues_(std::move(worker_queues)),
      per_worker_counts_(new std::atomic<uint64_t>[worker_queues_.size()]) {
    (void)worker_start_id;
    if (num_workers_ < 1) {
        throw std::invalid_argument("LoadBalancer: at least one worker queue is required");
    }
    for (int i = 0; i < num_workers_; ++i) {
        per_worker_counts_[i].store(0, std::memory_order_relaxed);
    }
}

LoadBalancer::~LoadBalancer() {
    stop();
}

void LoadBalancer::start() {
    if (started_) return; // single-use lifecycle
    started_ = true;
    running_.store(true, std::memory_order_release);
    try {
        thread_ = std::thread(&LoadBalancer::run, this);
    } catch (...) {
        running_.store(false, std::memory_order_release); // never ran
        throw;
    }
}

void LoadBalancer::stop() {
    input_queue_.close();
    join();
}

void LoadBalancer::join() {
    if (thread_.joinable()) {
        thread_.join();
    }
}

void LoadBalancer::run() {
    PacketView view;
    while (input_queue_.blockingPop(view)) {
        bumpCounter(packets_received_);

        const int worker_idx = selectWorker(view.tuple);

        // Backpressure: wait for space. Fails only if the worker queue was
        // closed by someone else, which the pipeline never does.
        if (worker_queues_[worker_idx]->blockingPush(view)) {
            bumpCounter(packets_dispatched_);
            bumpCounter(per_worker_counts_[worker_idx]);
        } else {
            bumpCounter(packets_rejected_);
        }
    }
    // Input closed and drained: this LB is the only producer of its worker
    // queues, so it can now close them.
    for (PacketQueue* q : worker_queues_) {
        q->close();
    }
    running_.store(false, std::memory_order_release);
}

int LoadBalancer::selectWorker(const FiveTuple& tuple) const noexcept {
    const uint64_t h = flowHash(tuple);
    return static_cast<int>((h / static_cast<uint64_t>(num_lbs_)) % static_cast<uint64_t>(num_workers_));
}

LoadBalancer::LBStats LoadBalancer::getStats() const {
    LBStats stats;
    stats.packets_received = packets_received_.load(std::memory_order_relaxed);
    stats.packets_dispatched = packets_dispatched_.load(std::memory_order_relaxed);
    stats.packets_rejected = packets_rejected_.load(std::memory_order_relaxed);
    stats.per_worker_packets.reserve(static_cast<size_t>(num_workers_));
    for (int i = 0; i < num_workers_; ++i) {
        stats.per_worker_packets.push_back(per_worker_counts_[i].load(std::memory_order_relaxed));
    }
    return stats;
}

LBManager::LBManager(int num_lbs, int workers_per_lb,
                     std::vector<PacketQueue*> worker_queues) {
    if (num_lbs < 1 || workers_per_lb < 1 ||
        worker_queues.size() != static_cast<size_t>(num_lbs) * static_cast<size_t>(workers_per_lb)) {
        throw std::invalid_argument("LBManager: worker_queues.size() must equal num_lbs * workers_per_lb");
    }
    lbs_.reserve(num_lbs);
    for (int i = 0; i < num_lbs; ++i) {
        // Disjoint slice [i*workers_per_lb, (i+1)*workers_per_lb): each worker
        // queue has exactly one producing LB.
        std::vector<PacketQueue*> lb_queues;
        int start = i * workers_per_lb;
        for (int j = 0; j < workers_per_lb; ++j) {
            lb_queues.push_back(worker_queues[start + j]);
        }
        lbs_.push_back(std::make_unique<LoadBalancer>(i, std::move(lb_queues), start, num_lbs));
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

void LBManager::joinAll() {
    for (auto& lb : lbs_) {
        lb->join();
    }
}

LoadBalancer& LBManager::getLBForPacket(const FiveTuple& tuple) noexcept {
    const uint64_t h = flowHash(tuple);
    return *lbs_[static_cast<size_t>(h % lbs_.size())];
}

LBManager::AggregatedStats LBManager::getAggregatedStats() const {
    AggregatedStats stats{0, 0};
    for (const auto& lb : lbs_) {
        auto lb_stats = lb->getStats();
        stats.total_received += lb_stats.packets_received;
        stats.total_dispatched += lb_stats.packets_dispatched;
    }
    return stats;
}

} // namespace Aegis
