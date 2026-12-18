#include "fast_path.h"
#include "rule_manager.h"
#include "sni_extractor.h"
#include "packet_parser.h"
#include <algorithm>
#include <stdexcept>

namespace Aegis {

PacketWorker::PacketWorker(int worker_id,
                           RuleManager* rule_manager,
                           PacketQueue* output_queue)
    : worker_id_(worker_id),
      output_queue_(output_queue),
      conn_tracker_(worker_id),
      rule_manager_(rule_manager),
      rule_reader_(rule_manager) {}

PacketWorker::~PacketWorker() {
    stop();
}

void PacketWorker::start() {
    if (started_) return; // single-use lifecycle
    started_ = true;
    running_.store(true, std::memory_order_release);
    try {
        thread_ = std::thread(&PacketWorker::run, this);
    } catch (...) {
        running_.store(false, std::memory_order_release); // never ran
        throw;
    }
}

void PacketWorker::stop() {
    // Graceful: closing the input lets run() drain what is already queued.
    input_queue_.close();
    join();
}

void PacketWorker::join() {
    if (thread_.joinable()) {
        thread_.join();
    }
}

void PacketWorker::run() {
    PacketView view;
    // blockingPop returns false only once the input is closed AND drained, so
    // no accepted packet is abandoned during shutdown.
    while (input_queue_.blockingPop(view)) {
        bumpCounter(packets_processed_);

        const PacketAction action = processPacket(view);
        view.action = action;

        if (action == PacketAction::DROP) {
            bumpCounter(packets_dropped_);
        } else {
            bumpCounter(packets_forwarded_);
        }

        // Ownership of the packet block moves to the output writer for both
        // FORWARD and DROP; the writer is the only stage that releases blocks.
        if (!output_queue_->blockingPush(view)) {
            bumpCounter(output_rejected_);
        }
    }
    // This worker is the sole producer of its output queue: closing it here
    // tells the writer that no further packet can arrive from this worker.
    output_queue_->close();
    running_.store(false, std::memory_order_release);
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

    // Apply blocking rules. A blocked connection is sticky (DROP), so the
    // lookup is skipped once the decision has been made.
    if (rule_manager_ && conn->action != PacketAction::DROP) {
        // Zero-copy: the SNI/host lives in the connection entry, no temporary
        // std::string is constructed.
        const std::string_view domain(conn->sni, conn->sni_len);
        const uint16_t dst_port = view.has_tcp ? view.tcp.dest_port
                                               : (view.has_udp ? view.udp.dest_port : 0);
        if (rule_reader_.check(view.ip.src_ip, dst_port, conn->app_type, domain).has_value()) {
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
                bumpCounter(sni_extractions_);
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
    stats.output_rejected = output_rejected_.load(std::memory_order_relaxed);
    return stats;
}

WorkerManager::WorkerManager(int num_workers, RuleManager* rule_manager,
                             std::vector<PacketQueue*> output_queues) {
    if (num_workers < 1 || output_queues.size() != static_cast<size_t>(num_workers)) {
        throw std::invalid_argument("WorkerManager: need exactly one output queue per worker");
    }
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

void WorkerManager::joinAll() {
    for (auto& w : workers_) {
        w->join();
    }
}

std::vector<PacketQueue*> WorkerManager::getQueuePtrs() noexcept {
    std::vector<PacketQueue*> ptrs;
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
