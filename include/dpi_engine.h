#ifndef DPI_ENGINE_H
#define DPI_ENGINE_H

#include "types.h"
#include "pcap_reader.h"
#include "packet_parser.h"
#include "packet_view.h"
#include "packet_pool.h"
#include "lock_free_queue.h"
#include "load_balancer.h"
#include "fast_path.h"
#include "rule_manager.h"
#include "connection_tracker.h"
#include <memory>
#include <thread>
#include <atomic>
#include <fstream>
#include <vector>
#include <string>

namespace Aegis {

class DPIEngine {
public:
    struct Config {
        int num_load_balancers = 1;
        int workers_per_lb = 1;
        std::string rules_file;
        bool verbose = false;
    };
    
    explicit DPIEngine(Config config);
    ~DPIEngine();

    // Disable copy
    DPIEngine(const DPIEngine&) = delete;
    DPIEngine& operator=(const DPIEngine&) = delete;
    
    bool initialize();
    
    // Process input file and write output file
    bool processFile(const std::string& input_file, const std::string& output_file);
    
    void start();
    void stop();
    void waitForCompletion();
    
    // ========== Rule Management ==========
    void blockIP(std::string_view ip);
    void unblockIP(std::string_view ip);
    
    void blockApp(AppType app);
    void blockApp(std::string_view app_name);
    void unblockApp(AppType app);
    void unblockApp(std::string_view app_name);
    
    void blockDomain(std::string_view domain);
    void unblockDomain(std::string_view domain);
    
    bool loadRules(const std::string& filename);
    bool saveRules(const std::string& filename);
    
    // ========== Reporting ==========
    [[nodiscard]] std::string generateReport() const;
    [[nodiscard]] std::string generateClassificationReport() const;
    [[nodiscard]] WorkerManager::AggregatedStats getStats() const noexcept;
    void printStatus() const;
    
    [[nodiscard]] RuleManager& getRuleManager() noexcept { return *rule_manager_; }
    [[nodiscard]] const Config& getConfig() const noexcept { return config_; }
    [[nodiscard]] bool isRunning() const noexcept { return running_.load(std::memory_order_acquire); }

private:
    Config config_;
    
    // Core memory pool
    PacketBufferPool packet_pool_;
    
    std::unique_ptr<RuleManager> rule_manager_;
    std::unique_ptr<GlobalConnectionTable> global_conn_table_;
    
    // Thread pools
    std::unique_ptr<WorkerManager> worker_manager_;
    std::unique_ptr<LBManager> lb_manager_;
    
    // Output handling (Worker-to-Writer SPSC Queues)
    std::vector<std::unique_ptr<LockFreeSPSCQueue<PacketView, 8192>>> worker_to_writer_queues_;
    std::vector<LockFreeSPSCQueue<PacketView, 8192>*> raw_writer_queues_;
    
    std::thread output_thread_;
    std::ofstream output_file_;
    
    // Statistics
    std::atomic<uint64_t> total_packets_{0};
    std::atomic<uint64_t> total_bytes_{0};
    std::atomic<uint64_t> forwarded_packets_{0};
    std::atomic<uint64_t> dropped_packets_{0};
    
    // Control
    std::atomic<bool> running_{false};
    std::atomic<bool> processing_complete_{false};
    std::atomic<bool> reader_success_{true};
    
    // Reader thread
    std::thread reader_thread_;
    
    // Thread routines
    void outputThreadFunc();
    void readerThreadFunc(const std::string& input_file);
    
    // Write PCAP structures
    bool writeOutputHeader(const PcapGlobalHeader& header);
    void writeOutputPacket(const PacketView& view);
};

} // namespace Aegis

#endif // DPI_ENGINE_H
