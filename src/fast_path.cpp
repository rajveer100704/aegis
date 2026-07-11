#include "fast_path.h"
#include "rule_manager.h"
#include "sni_extractor.h"
#include "packet_parser.h"
#include <algorithm>

namespace Aegis {

PacketWorker::PacketWorker(int worker_id,
                           RuleManager* rule_manager,
                           LockFreeSPSCQueue<PacketView, 8192>* output_queue)
    : worker_id_(worker_id),
      output_queue_(output_queue),
      conn_tracker_(worker_id),
      rule_manager_(rule_manager) {}

PacketWorker::~PacketWorker() {
    stop();
}

void PacketWorker::start() {
    if (running_.load(std::memory_order_acquire)) return;
    running_.store(true, std::memory_order_release);
    thread_ = std::thread(&PacketWorker::run, this);
}

void PacketWorker::stop() {
    if (!running_.load(std::memory_order_acquire)) return;
    running_.store(false, std::memory_order_release);
    input_queue_.shutdown();
    if (thread_.joinable()) {
        thread_.join();
    }
}

void PacketWorker::run() {
    PacketView view;
    while (running_.load(std::memory_order_relaxed)) {
        if (input_queue_.pop(view)) {
            packets_processed_.fetch_add(1, std::memory_order_relaxed);
            
            PacketAction action = processPacket(view);
            view.action = action;
            
            if (action == PacketAction::DROP) {
                packets_dropped_.fetch_add(1, std::memory_order_relaxed);
            } else {
                packets_forwarded_.fetch_add(1, std::memory_order_relaxed);
            }
            
            // Forward to Output Writer using blocking SPSC push for backpressure
            output_queue_->blockingPush(view);
        } else {
            std::this_thread::yield();
        }
    }
}

PacketAction PacketWorker::processPacket(PacketView& view) noexcept {
    if (!view.has_ip) {
        return PacketAction::FORWARD;
    }

    Connection* conn = conn_tracker_.getOrCreateConnection(view.tuple);
    if (!conn) {
        return PacketAction::FORWARD; // Table full, allow packet but don't track
    }

    // Determine direction
    bool is_outbound = (view.ip.src_ip == conn->tuple.src_ip);
    conn_tracker_.updateConnection(conn, view.total_length, is_outbound);

    // Track TCP Handshake/FIN State
    if (view.has_tcp) {
        uint8_t flags = view.tcp.tcp_flags;
        if (flags & TCPFlags::SYN) {
            conn->syn_seen = true;
            if (flags & TCPFlags::ACK) {
                conn->syn_ack_seen = true;
                conn->state = ConnectionState::ESTABLISHED;
            }
        }
        if (flags & TCPFlags::FIN) {
            conn->fin_seen = true;
            conn->state = ConnectionState::CLOSED;
        }
    }

    // Classify connection if unclassified
    if (conn->state == ConnectionState::NEW || conn->state == ConnectionState::ESTABLISHED) {
        inspectPayload(view, conn);
    }

    // Apply rule manager blocking rules
    if (rule_manager_) {
        // Query DNS name or SNI representation
        std::string_view domain_to_check(conn->sni, conn->sni_len);
        
        // Convert string_view to string for matching in current rule_manager
        std::string domain_str(domain_to_check);
        auto reason = rule_manager_->shouldBlock(
            view.ip.src_ip,
            view.has_tcp ? view.tcp.dest_port : (view.has_udp ? view.udp.dest_port : 0),
            conn->app_type,
            domain_str
        );
        
        if (reason.has_value()) {
            conn_tracker_.blockConnection(conn);
        }
    }

    return conn->action;
}

void PacketWorker::inspectPayload(PacketView& view, Connection* conn) noexcept {
    std::string_view payload = view.payload();
    if (payload.empty()) return;

    const auto* payload_data = reinterpret_cast<const uint8_t*>(payload.data());
    size_t length = payload.length();

    if (view.has_tcp) {
        // 1. SSL/TLS Client Hello parsing
        if (SNIExtractor::isTLSClientHello(payload_data, length)) {
            std::string_view sni = SNIExtractor::extract(payload_data, length);
            if (!sni.empty()) {
                conn_tracker_.classifyConnection(conn, AppType::HTTPS, sni);
                sni_extractions_.fetch_add(1, std::memory_order_relaxed);
            }
            return;
        }

        // 2. HTTP Request Parsing
        if (HTTPHostExtractor::isHTTPRequest(payload_data, length)) {
            std::string_view host = HTTPHostExtractor::extract(payload_data, length);
            if (!host.empty()) {
                conn_tracker_.classifyConnection(conn, AppType::HTTP, host);
            }
            return;
        }
    } else if (view.has_udp) {
        // 3. DNS Query Label Parsing
        if (DNSExtractor::isDNSQuery(payload_data, length)) {
            char dns_name[128] = {0};
            size_t len = DNSExtractor::extractQuery(payload_data, length, dns_name, sizeof(dns_name));
            if (len > 0) {
                conn_tracker_.classifyConnection(conn, AppType::DNS, std::string_view(dns_name, len));
            }
        }
    }
}

PacketWorker::WorkerStats PacketWorker::getStats() const noexcept {
    WorkerStats stats;
    stats.packets_processed = packets_processed_.load(std::memory_order_relaxed);
    stats.packets_forwarded = packets_forwarded_.load(std::memory_order_relaxed);
    stats.packets_dropped = packets_dropped_.load(std::memory_order_relaxed);
    stats.connections_tracked = conn_tracker_.getActiveCount();
    stats.sni_extractions = sni_extractions_.load(std::memory_order_relaxed);
    return stats;
}

WorkerManager::WorkerManager(int num_workers, RuleManager* rule_manager,
                             std::vector<LockFreeSPSCQueue<PacketView, 8192>*> output_queues) {
    workers_.reserve(num_workers);
    for (int i = 0; i < num_workers; ++i) {
        workers_.push_back(std::make_unique<PacketWorker>(i, rule_manager, output_queues[i]));
    }
}

void WorkerManager::startAll() {
    for (auto& w : workers_) {
        w->start();
    }
}

void WorkerManager::stopAll() {
    for (auto& w : workers_) {
        w->stop();
    }
}

std::vector<LockFreeSPSCQueue<PacketView, 8192>*> WorkerManager::getQueuePtrs() noexcept {
    std::vector<LockFreeSPSCQueue<PacketView, 8192>*> ptrs;
    ptrs.reserve(workers_.size());
    for (auto& w : workers_) {
        ptrs.push_back(&w->getInputQueue());
    }
    return ptrs;
}

WorkerManager::AggregatedStats WorkerManager::getAggregatedStats() const noexcept {
    AggregatedStats stats{0, 0, 0, 0};
    for (const auto& w : workers_) {
        auto w_stats = w->getStats();
        stats.total_processed += w_stats.packets_processed;
        stats.total_forwarded += w_stats.packets_forwarded;
        stats.total_dropped += w_stats.packets_dropped;
        stats.total_connections += w_stats.connections_tracked;
    }
    return stats;
}

} // namespace Aegis
