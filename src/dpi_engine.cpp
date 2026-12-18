#include "dpi_engine.h"
#include <iostream>
#include <sstream>
#include <iomanip>
#include <chrono>
#include <filesystem>
#include <system_error>

namespace Aegis {

DPIEngine::DPIEngine(Config config)
    : config_(std::move(config)),
      rule_manager_(std::make_unique<RuleManager>()) {}

DPIEngine::~DPIEngine() {
    stop();
}

bool DPIEngine::initialize() {
    std::lock_guard<std::mutex> lock(lifecycle_mutex_);
    if (state_ != State::CREATED) {
        return state_ == State::INITIALIZED;
    }
    if (config_.num_load_balancers < 1 || config_.workers_per_lb < 1) {
        std::cerr << "Error: num_load_balancers and workers_per_lb must be >= 1" << std::endl;
        return false;
    }
    const int num_workers = config_.num_load_balancers * config_.workers_per_lb;

    // Load rules before creating any pipeline object, so a failure leaves the
    // engine untouched in State::CREATED and initialize() can be retried.
    if (!config_.rules_file.empty()) {
        if (!rule_manager_->loadRules(config_.rules_file)) {
            std::cerr << "Error: Could not load rules file: " << config_.rules_file << std::endl;
            return false;
        }
    }

    // One private SPSC queue per worker towards the writer.
    worker_to_writer_queues_.reserve(num_workers);
    raw_writer_queues_.reserve(num_workers);
    for (int i = 0; i < num_workers; ++i) {
        auto q = std::make_unique<PacketQueue>();
        raw_writer_queues_.push_back(q.get());
        worker_to_writer_queues_.push_back(std::move(q));
    }

    global_conn_table_ = std::make_unique<GlobalConnectionTable>(num_workers);

    worker_manager_ = std::make_unique<WorkerManager>(num_workers, rule_manager_.get(), raw_writer_queues_);
    for (int i = 0; i < num_workers; ++i) {
        global_conn_table_->registerTracker(i, &worker_manager_->getWorker(i).getConnectionTracker());
    }

    auto worker_queues = worker_manager_->getQueuePtrs();
    lb_manager_ = std::make_unique<LBManager>(config_.num_load_balancers, config_.workers_per_lb, worker_queues);

    // Output stream buffer allocated once, outside the packet path.
    output_buffer_.resize(1 << 20);

    state_ = State::INITIALIZED;
    return true;
}

bool DPIEngine::processFile(const std::string& input_file, const std::string& output_file) {
    {
        std::lock_guard<std::mutex> lock(lifecycle_mutex_);
        if (state_ != State::INITIALIZED) {
            std::cerr << "Error: processFile requires a freshly initialized engine (single-use)" << std::endl;
            return false;
        }

        // Validate input before any thread exists: a missing or corrupt file
        // fails fast with nothing to unwind.
        if (config_.verbose) {
            std::cout << "[Reader] Opening input file: " << input_file << std::endl;
        }
        if (!pcap_reader_.open(input_file)) {
            std::cerr << "[Reader] Error: Failed to open input file: " << input_file << std::endl;
            reader_status_.store(PcapReader::ReadStatus::NOT_OPEN, std::memory_order_relaxed);
            return false;
        }

        // Opening the output truncates it; if it is the input (same path, an
        // alias or a hard link) that would destroy the capture being read.
        std::error_code same_ec;
        if (std::filesystem::equivalent(input_file, output_file, same_ec) && !same_ec) {
            std::cerr << "Error: input and output refer to the same file: " << input_file << std::endl;
            pcap_reader_.close();
            return false;
        }

        output_file_.rdbuf()->pubsetbuf(output_buffer_.data(), static_cast<std::streamsize>(output_buffer_.size()));
        output_file_.open(output_file, std::ios::binary | std::ios::trunc);
        if (!output_file_.is_open()) {
            std::cerr << "Error: Could not open output file: " << output_file << std::endl;
            pcap_reader_.close();
            return false;
        }
        if (!writeOutputHeader(pcap_reader_.getGlobalHeader())) {
            std::cerr << "Error: Failed to write PCAP global header to output" << std::endl;
            output_file_.close();
            pcap_reader_.close();
            return false;
        }

        startLocked();
        // Thread creation gives the reader a happens-before view of
        // pcap_reader_ and the reset counters.
        try {
            reader_thread_ = std::thread(&DPIEngine::readerThreadFunc, this);
        } catch (...) {
            // No reader, so nothing was ever pushed: the normal shutdown
            // closes the LB inputs and drains the (empty) pipeline.
            waitForCompletionLocked();
            throw;
        }
    }

    waitForCompletion();

    // END_OF_FILE implies the reader consumed the whole input (a stop request
    // that arrived earlier leaves the status at OK).
    const auto stats = getPipelineStats();
    return stats.reader_status == PcapReader::ReadStatus::END_OF_FILE &&
           stats.write_errors == 0 &&
           stats.reader_rejected == 0 &&
           stats.stage_rejected == 0 &&
           stats.residual_packets == 0 &&
           stats.buffers_outstanding == 0 &&
           stats.invalid_releases == 0;
}

void DPIEngine::start() {
    std::lock_guard<std::mutex> lock(lifecycle_mutex_);
    startLocked();
}

void DPIEngine::startLocked() {
    if (state_ != State::INITIALIZED) return;
    state_ = State::RUNNING;
    running_.store(true, std::memory_order_release);

    // Consumers are started before producers; any order would be correct
    // because the queues buffer, but this avoids an initial backlog.
    try {
        output_thread_ = std::thread(&DPIEngine::outputThreadFunc, this);
        worker_manager_->startAll();
        lb_manager_->startAll();
    } catch (...) {
        abortStartLocked();
        throw;
    }
}

void DPIEngine::abortStartLocked() noexcept {
    // A stage whose thread was never created never closes its downstream
    // queues, so the normal close cascade would leave the stages that did
    // start blocked forever. Cancel every queue (cancel() is the third-thread
    // abort; no packet exists yet because neither the reader nor an external
    // producer has run), then join through the normal shutdown path.
    for (int i = 0; i < lb_manager_->getNumLBs(); ++i) lb_manager_->getLB(i).getInputQueue().cancel();
    for (int i = 0; i < worker_manager_->getNumWorkers(); ++i) worker_manager_->getWorkerQueue(i).cancel();
    for (auto* q : raw_writer_queues_) q->cancel();
    waitForCompletionLocked();
}

void DPIEngine::requestStop() noexcept {
    stop_requested_.store(true, std::memory_order_release);
}

void DPIEngine::stop() {
    requestStop();
    waitForCompletion();
}

void DPIEngine::waitForCompletion() {
    std::lock_guard<std::mutex> lock(lifecycle_mutex_);
    waitForCompletionLocked();
}

void DPIEngine::waitForCompletionLocked() {
    if (state_ != State::RUNNING) return;

    // 1. Reader: finishes at EOF/error/stop request and closes the LB inputs.
    if (reader_thread_.joinable()) {
        reader_thread_.join();
    }
    // Without a reader thread the caller was the producer; either way no one
    // pushes into the LB inputs any more, so closing them is now safe.
    for (int i = 0; i < lb_manager_->getNumLBs(); ++i) {
        lb_manager_->getLB(i).getInputQueue().close();
    }

    // 2. Load balancers drain, then close their worker queues.
    lb_manager_->joinAll();
    // 3. Workers drain, then close their writer queues.
    worker_manager_->joinAll();
    // 4. Writer drains until every writer queue is closed and empty.
    if (output_thread_.joinable()) {
        output_thread_.join();
    }

    // 5. All pipeline threads are joined: from here on this thread is the
    //    only user of the queues and the pool. Under the protocol above every
    //    queue is empty; anything left is a bug, counted and reclaimed.
    uint64_t residual = 0;
    PacketView view;
    auto reclaim = [&](PacketQueue& q) {
        while (q.pop(view)) {
            ++residual;
            packet_pool_.releaseBlock(view.block_idx);
        }
    };
    for (int i = 0; i < lb_manager_->getNumLBs(); ++i) reclaim(lb_manager_->getLB(i).getInputQueue());
    for (int i = 0; i < worker_manager_->getNumWorkers(); ++i) reclaim(worker_manager_->getWorkerQueue(i));
    for (auto* q : raw_writer_queues_) reclaim(*q);
    residual_packets_.store(residual, std::memory_order_relaxed);

    if (reader_spare_block_ >= 0) {
        packet_pool_.releaseBlock(static_cast<uint32_t>(reader_spare_block_));
        reader_spare_block_ = -1;
    }

    if (output_file_.is_open()) {
        // A failure may surface at flush() or only at close() (filesystems
        // that report delayed write errors on close); either fails the run.
        output_file_.flush();
        const bool flushed = output_file_.good();
        output_file_.close();
        if (!flushed || output_file_.fail()) {
            bumpCounter(write_errors_);
        }
    }
    pcap_reader_.close();

    running_.store(false, std::memory_order_release);
    state_ = State::FINISHED;
}

std::string DPIEngine::diagnosticSnapshot() {
    std::ostringstream os;
    os << "reader: read=" << packets_read_.load(std::memory_order_relaxed)
       << " parse_err=" << parse_errors_.load(std::memory_order_relaxed)
       << " rejected=" << reader_rejected_.load(std::memory_order_relaxed)
       << " status=" << static_cast<int>(reader_status_.load(std::memory_order_relaxed))
       << " stop_requested=" << stop_requested_.load(std::memory_order_relaxed)
       << " engine_running=" << running_.load(std::memory_order_relaxed) << "\n";
    if (!lb_manager_ || !worker_manager_) {
        os << "(not initialized)\n";
        return os.str();
    }
    for (int i = 0; i < lb_manager_->getNumLBs(); ++i) {
        LoadBalancer& lb = lb_manager_->getLB(i);
        const auto st = lb.getStats();
        os << "lb[" << i << "]: in.size=" << lb.getInputQueue().size()
           << " in.closed=" << lb.getInputQueue().isClosed()
           << " running=" << lb.isRunning()
           << " received=" << st.packets_received << " dispatched=" << st.packets_dispatched
           << " rejected=" << st.packets_rejected << "\n";
    }
    for (int j = 0; j < worker_manager_->getNumWorkers(); ++j) {
        PacketWorker& w = worker_manager_->getWorker(j);
        const auto st = w.getStats();
        os << "worker[" << j << "]: in.size=" << w.getInputQueue().size()
           << " in.closed=" << w.getInputQueue().isClosed()
           << " running=" << w.isRunning()
           << " processed=" << st.packets_processed << " out_rejected=" << st.output_rejected;
        if (static_cast<size_t>(j) < raw_writer_queues_.size()) {
            os << " | writer_q.size=" << raw_writer_queues_[j]->size()
               << " writer_q.closed=" << raw_writer_queues_[j]->isClosed();
        }
        os << "\n";
    }
    os << "writer: handled=" << total_packets_.load(std::memory_order_relaxed)
       << " forwarded=" << forwarded_packets_.load(std::memory_order_relaxed)
       << " dropped=" << dropped_packets_.load(std::memory_order_relaxed)
       << " write_errors=" << write_errors_.load(std::memory_order_relaxed) << "\n";
    os << "pool: outstanding=" << packet_pool_.getOutstandingCount()
       << " invalid_releases=" << packet_pool_.getInvalidReleaseCount() << "\n";
    return os.str();
}

void DPIEngine::readerThreadFunc() {
    PcapReader::ReadStatus status = PcapReader::ReadStatus::OK;
    uint32_t ts_sec = 0, ts_usec = 0, incl_len = 0;

    while (!stop_requested_.load(std::memory_order_acquire)) {
        // Reuse the spare block (left over from a rejected/unread packet)
        // before taking a new one from the pool.
        int32_t block_idx = reader_spare_block_;
        reader_spare_block_ = -1;
        if (block_idx < 0) {
            block_idx = packet_pool_.acquireBlock();
            if (block_idx < 0) {
                // Pool exhausted: natural backpressure. The writer keeps
                // releasing blocks, so this cannot wait forever.
                cpuRelax();
                std::this_thread::yield();
                continue;
            }
        }

        uint8_t* buf = packet_pool_.getBlockData(static_cast<uint32_t>(block_idx));
        if (!pcap_reader_.readNextPacket(buf, PacketBufferPool::BlockSize, ts_sec, ts_usec, incl_len)) {
            reader_spare_block_ = block_idx;
            status = pcap_reader_.lastStatus();
            break;
        }
        bumpCounter(packets_read_);

        PacketView view;
        if (!PacketParser::parse(static_cast<uint32_t>(block_idx), buf, incl_len, ts_sec, ts_usec, view)) {
            bumpCounter(parse_errors_);
            reader_spare_block_ = block_idx; // never entered the pipeline
            continue;
        }

        LoadBalancer& lb = lb_manager_->getLBForPacket(view.tuple);
        if (!lb.getInputQueue().blockingPush(view)) {
            // Only possible if the LB queue was closed by someone else.
            bumpCounter(reader_rejected_);
            reader_spare_block_ = block_idx;
            break;
        }
        // Ownership of block_idx now belongs to the load balancer.
    }

    // OK here means the loop ended because of a stop request, not EOF/error.
    reader_status_.store(status, std::memory_order_relaxed);

    // The reader is the sole producer of every LB input queue.
    for (int i = 0; i < lb_manager_->getNumLBs(); ++i) {
        lb_manager_->getLB(i).getInputQueue().close();
    }
}

void DPIEngine::handleOutput(const PacketView& view) noexcept {
    bumpCounter(total_packets_);
    bumpCounter(total_bytes_, view.total_length);

    if (view.action == PacketAction::DROP) {
        bumpCounter(dropped_packets_);
    } else if (!output_file_.is_open()) {
        // start()-only mode without an output sink: forwarded but discarded.
        bumpCounter(forwarded_packets_);
    } else if (writeOutputPacket(view)) {
        bumpCounter(forwarded_packets_);
    } else {
        bumpCounter(write_errors_);
    }

    // The writer is the single point of release for every pipeline packet.
    packet_pool_.releaseBlock(view.block_idx);
}

void DPIEngine::outputThreadFunc() {
    const size_t num_queues = raw_writer_queues_.size();
    std::vector<char> done(num_queues, 0); // allocated once, before the loop
    size_t open_queues = num_queues;
    PacketView view;
    SpinBackoff backoff;
    constexpr int kBatch = 64; // bound per-queue work to keep the scan fair

    while (open_queues > 0) {
        bool progressed = false;
        for (size_t i = 0; i < num_queues; ++i) {
            if (done[i]) continue;
            PacketQueue& q = *raw_writer_queues_[i];
            int n = 0;
            while (n < kBatch && q.pop(view)) {
                handleOutput(view);
                ++n;
            }
            if (n > 0) {
                progressed = true;
            } else if (q.drained()) {
                // Closed by its worker and empty: nothing more can arrive.
                done[i] = 1;
                --open_queues;
            }
        }
        if (progressed) {
            backoff.reset();
        } else {
            backoff.pause();
        }
    }
}

bool DPIEngine::writeOutputHeader(const PcapGlobalHeader& header) {
    if (!output_file_.is_open()) return false;
    output_file_.write(reinterpret_cast<const char*>(&header), sizeof(PcapGlobalHeader));
    return output_file_.good();
}

bool DPIEngine::writeOutputPacket(const PacketView& view) noexcept {
    if (!output_file_.is_open() || !view.buffer) return false;

    PcapPacketHeader header{};
    header.ts_sec = view.ts_sec;
    header.ts_usec = view.ts_usec;
    header.incl_len = static_cast<uint32_t>(view.total_length);
    header.orig_len = static_cast<uint32_t>(view.total_length);

    output_file_.write(reinterpret_cast<const char*>(&header), sizeof(PcapPacketHeader));
    output_file_.write(reinterpret_cast<const char*>(view.buffer), static_cast<std::streamsize>(view.total_length));
    return output_file_.good();
}

DPIEngine::PipelineStats DPIEngine::getPipelineStats() const noexcept {
    PipelineStats s{};
    s.packets_read = packets_read_.load(std::memory_order_relaxed);
    s.parse_errors = parse_errors_.load(std::memory_order_relaxed);
    s.reader_rejected = reader_rejected_.load(std::memory_order_relaxed);
    s.stage_rejected = 0;
    if (lb_manager_ && worker_manager_) {
        for (int i = 0; i < lb_manager_->getNumLBs(); ++i) {
            s.stage_rejected += lb_manager_->getLB(i).packetsRejected();
        }
        for (int j = 0; j < worker_manager_->getNumWorkers(); ++j) {
            s.stage_rejected += worker_manager_->getWorker(j).getStats().output_rejected;
        }
    }
    s.packets_processed = total_packets_.load(std::memory_order_relaxed);
    s.bytes_processed = total_bytes_.load(std::memory_order_relaxed);
    s.packets_forwarded = forwarded_packets_.load(std::memory_order_relaxed);
    s.packets_dropped = dropped_packets_.load(std::memory_order_relaxed);
    s.write_errors = write_errors_.load(std::memory_order_relaxed);
    s.residual_packets = residual_packets_.load(std::memory_order_relaxed);
    s.buffers_outstanding = packet_pool_.getOutstandingCount();
    s.invalid_releases = packet_pool_.getInvalidReleaseCount();
    s.reader_status = reader_status_.load(std::memory_order_relaxed);
    return s;
}

void DPIEngine::blockIP(std::string_view ip) { rule_manager_->blockIP(ip); }
void DPIEngine::unblockIP(std::string_view ip) { rule_manager_->unblockIP(ip); }
void DPIEngine::blockApp(AppType app) { rule_manager_->blockApp(app); }

void DPIEngine::blockApp(std::string_view app_name) {
    for (int i = 0; i < static_cast<int>(AppType::APP_COUNT); ++i) {
        if (appTypeToString(static_cast<AppType>(i)) == app_name) {
            blockApp(static_cast<AppType>(i));
            break;
        }
    }
}

void DPIEngine::unblockApp(AppType app) { rule_manager_->unblockApp(app); }

void DPIEngine::unblockApp(std::string_view app_name) {
    for (int i = 0; i < static_cast<int>(AppType::APP_COUNT); ++i) {
        if (appTypeToString(static_cast<AppType>(i)) == app_name) {
            unblockApp(static_cast<AppType>(i));
            break;
        }
    }
}

void DPIEngine::blockDomain(std::string_view domain) { rule_manager_->blockDomain(domain); }
void DPIEngine::unblockDomain(std::string_view domain) { rule_manager_->unblockDomain(domain); }

bool DPIEngine::loadRules(const std::string& filename) { return rule_manager_->loadRules(filename); }
bool DPIEngine::saveRules(const std::string& filename) { return rule_manager_->saveRules(filename); }

WorkerManager::AggregatedStats DPIEngine::getStats() const noexcept {
    if (!worker_manager_) return {0, 0, 0, 0};
    return worker_manager_->getAggregatedStats();
}

std::string DPIEngine::generateReport() const {
    std::ostringstream ss;
    auto w_stats = getStats();
    auto p = getPipelineStats();
    ss << "\n========================================\n"
       << "       AEGIS PACKET FRAMEWORK REPORT     \n"
       << "========================================\n"
       << "  Packets Read        : " << p.packets_read << "\n"
       << "  Parse Errors        : " << p.parse_errors << "\n"
       << "  Packets Processed   : " << p.packets_processed << "\n"
       << "  Bytes Processed     : " << p.bytes_processed << "\n"
       << "  Packets Forwarded   : " << p.packets_forwarded << "\n"
       << "  Packets Dropped     : " << p.packets_dropped << "\n"
       << "  Write Errors        : " << p.write_errors << "\n"
       << "  Active Connections  : " << w_stats.total_connections << "\n"
       << "========================================\n";
    if (global_conn_table_) {
        ss << global_conn_table_->generateReport();
    }
    return ss.str();
}

std::string DPIEngine::generateClassificationReport() const {
    return "Application distribution is tracked per active flow.\n";
}

void DPIEngine::printStatus() const {
    std::cout << "Aegis active: " << total_packets_.load() << " packets processed." << std::endl;
}

} // namespace Aegis
