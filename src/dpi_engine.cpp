#include "dpi_engine.h"
#include <iostream>
#include <sstream>
#include <iomanip>
#include <chrono>

namespace Aegis {

DPIEngine::DPIEngine(Config config)
    : config_(std::move(config)),
      rule_manager_(std::make_unique<RuleManager>()) {}

DPIEngine::~DPIEngine() {
    stop();
}

bool DPIEngine::initialize() {
    int num_workers = config_.num_load_balancers * config_.workers_per_lb;
    
    // Allocate private SPSC queues from workers to writer
    worker_to_writer_queues_.reserve(num_workers);
    raw_writer_queues_.reserve(num_workers);
    for (int i = 0; i < num_workers; ++i) {
        auto q = std::make_unique<LockFreeSPSCQueue<PacketView, 8192>>();
        raw_writer_queues_.push_back(q.get());
        worker_to_writer_queues_.push_back(std::move(q));
    }
    
    global_conn_table_ = std::make_unique<GlobalConnectionTable>(num_workers);
    
    // Initialize worker cores
    worker_manager_ = std::make_unique<WorkerManager>(num_workers, rule_manager_.get(), raw_writer_queues_);
    for (int i = 0; i < num_workers; ++i) {
        global_conn_table_->registerTracker(i, &worker_manager_->getWorker(i).getConnectionTracker());
    }
    
    // Initialize load balancer manager
    auto worker_queues = worker_manager_->getQueuePtrs();
    lb_manager_ = std::make_unique<LBManager>(config_.num_load_balancers, config_.workers_per_lb, worker_queues);
    
    if (!config_.rules_file.empty()) {
        loadRules(config_.rules_file);
    }
    
    return true;
}

bool DPIEngine::processFile(const std::string& input_file, const std::string& output_file) {
    output_file_.open(output_file, std::ios::binary);
    if (!output_file_.is_open()) {
        std::cerr << "Error: Could not open output file: " << output_file << std::endl;
        return false;
    }
    
    start();
    
    // Start Ingestion Reader Thread
    processing_complete_.store(false, std::memory_order_release);
    reader_success_.store(true, std::memory_order_release);
    reader_thread_ = std::thread(&DPIEngine::readerThreadFunc, this, input_file);
    
    waitForCompletion();
    
    stop();
    return reader_success_.load(std::memory_order_acquire);
}

void DPIEngine::start() {
    if (running_.load(std::memory_order_acquire)) return;
    running_.store(true, std::memory_order_release);
    
    // Start Output Writer thread
    output_thread_ = std::thread(&DPIEngine::outputThreadFunc, this);
    
    // Start pipeline stages
    worker_manager_->startAll();
    lb_manager_->startAll();
}

void DPIEngine::stop() {
    if (!running_.load(std::memory_order_acquire)) return;
    running_.store(false, std::memory_order_release);
    
    if (reader_thread_.joinable()) {
        reader_thread_.join();
    }
    
    lb_manager_->stopAll();
    worker_manager_->stopAll();
    
    if (output_thread_.joinable()) {
        output_thread_.join();
    }
    
    if (output_file_.is_open()) {
        output_file_.close();
    }
}

void DPIEngine::waitForCompletion() {
    if (reader_thread_.joinable()) {
        reader_thread_.join();
    }
    
    // Wait until all queues are drained
    bool queues_empty = false;
    while (!queues_empty) {
        queues_empty = true;
        
        // 1. Check Load Balancer input queues
        for (int i = 0; i < config_.num_load_balancers; ++i) {
            if (!lb_manager_->getLB(i).getInputQueue().empty()) {
                queues_empty = false;
                break;
            }
        }
        if (!queues_empty) {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
            continue;
        }
        
        // 2. Check Worker input queues
        int num_workers = config_.num_load_balancers * config_.workers_per_lb;
        for (int i = 0; i < num_workers; ++i) {
            if (!worker_manager_->getWorker(i).getInputQueue().empty()) {
                queues_empty = false;
                break;
            }
        }
        if (!queues_empty) {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
            continue;
        }
        
        // 3. Check Worker-to-Writer output queues
        for (auto* q : raw_writer_queues_) {
            if (!q->empty()) {
                queues_empty = false;
                break;
            }
        }
        if (!queues_empty) {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
    }
    
    processing_complete_.store(true, std::memory_order_release);
}

void DPIEngine::readerThreadFunc(const std::string& input_file) {
    std::cout << "[Reader] Opening input file: " << input_file << std::endl;
    PcapReader reader;
    if (!reader.open(input_file)) {
        std::cerr << "[Reader] Error: Failed to open input file: " << input_file << std::endl;
        reader_success_.store(false, std::memory_order_release);
        processing_complete_.store(true, std::memory_order_release);
        return;
    }
    
    std::cout << "[Reader] Successfully opened PCAP file" << std::endl;
    if (!writeOutputHeader(reader.getGlobalHeader())) {
        std::cerr << "[Reader] Error: Failed to write PCAP global header to output" << std::endl;
        reader_success_.store(false, std::memory_order_release);
        processing_complete_.store(true, std::memory_order_release);
        return;
    }
    
    uint32_t ts_sec = 0, ts_usec = 0, incl_len = 0;
    while (running_.load(std::memory_order_relaxed)) {
        int32_t block_idx = packet_pool_.acquireBlock();
        if (block_idx == -1) {
            std::this_thread::yield();
            continue; // Natural backpressure if queue or pool is full
        }
        
        uint8_t* buf = packet_pool_.getBlockData(block_idx);
        if (!reader.readNextPacket(buf, 2048, ts_sec, ts_usec, incl_len)) {
            packet_pool_.releaseBlock(block_idx);
            break; // EOF
        }
        
        PacketView view;
        if (PacketParser::parse(block_idx, buf, incl_len, ts_sec, ts_usec, view)) {
            LoadBalancer& lb = lb_manager_->getLBForPacket(view.tuple);
            lb.getInputQueue().blockingPush(view);
        } else {
            packet_pool_.releaseBlock(block_idx);
        }
    }
}

void DPIEngine::outputThreadFunc() {
    PacketView view;
    size_t num_queues = raw_writer_queues_.size();
    while (running_.load(std::memory_order_relaxed) || !processing_complete_.load(std::memory_order_relaxed)) {
        bool processed_any = false;
        for (size_t i = 0; i < num_queues; ++i) {
            if (raw_writer_queues_[i]->pop(view)) {
                processed_any = true;
                total_packets_.fetch_add(1, std::memory_order_relaxed);
                total_bytes_.fetch_add(view.total_length, std::memory_order_relaxed);
                
                if (view.action == PacketAction::FORWARD) {
                    writeOutputPacket(view);
                    forwarded_packets_.fetch_add(1, std::memory_order_relaxed);
                } else {
                    dropped_packets_.fetch_add(1, std::memory_order_relaxed);
                }
                
                packet_pool_.releaseBlock(view.block_idx);
            }
        }
        if (!processed_any) {
            std::this_thread::yield();
        }
    }
    
    // Drain
    for (size_t i = 0; i < num_queues; ++i) {
        while (raw_writer_queues_[i]->pop(view)) {
            total_packets_.fetch_add(1, std::memory_order_relaxed);
            total_bytes_.fetch_add(view.total_length, std::memory_order_relaxed);
            if (view.action == PacketAction::FORWARD) {
                writeOutputPacket(view);
                forwarded_packets_.fetch_add(1, std::memory_order_relaxed);
            } else {
                dropped_packets_.fetch_add(1, std::memory_order_relaxed);
            }
            packet_pool_.releaseBlock(view.block_idx);
        }
    }
}

bool DPIEngine::writeOutputHeader(const PcapGlobalHeader& header) {
    if (!output_file_.is_open()) return false;
    output_file_.write(reinterpret_cast<const char*>(&header), sizeof(PcapGlobalHeader));
    return output_file_.good();
}

void DPIEngine::writeOutputPacket(const PacketView& view) {
    if (!output_file_.is_open() || !view.buffer) return;
    
    PcapPacketHeader header{};
    header.ts_sec = view.ts_sec;
    header.ts_usec = view.ts_usec;
    header.incl_len = static_cast<uint32_t>(view.total_length);
    header.orig_len = static_cast<uint32_t>(view.total_length);
    
    output_file_.write(reinterpret_cast<const char*>(&header), sizeof(PcapPacketHeader));
    output_file_.write(reinterpret_cast<const char*>(view.buffer), view.total_length);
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
    ss << "\n========================================\n"
       << "       AEGIS PACKET FRAMEWORK REPORT     \n"
       << "========================================\n"
       << "  Packets Ingested    : " << total_packets_.load() << "\n"
       << "  Bytes Processed     : " << total_bytes_.load() << "\n"
       << "  Packets Forwarded   : " << forwarded_packets_.load() << "\n"
       << "  Packets Dropped     : " << dropped_packets_.load() << "\n"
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
