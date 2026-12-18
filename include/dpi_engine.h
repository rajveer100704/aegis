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
#include <mutex>
#include <thread>
#include <atomic>
#include <fstream>
#include <vector>
#include <string>

namespace Aegis {

// ============================================================================
// DPIEngine
//
// Thread topology (every arrow is a dedicated SPSC queue):
//
//   reader --> LB[i].input              (1 producer: reader, 1 consumer: LB i)
//   LB[i]  --> worker[j].input          (j in LB i's disjoint slice)
//   worker[j] --> writer_queue[j]       (1 producer: worker j, 1 consumer: writer)
//   writer --> PacketBufferPool free list (1 producer: writer, 1 consumer: reader)
//
// PACKET OWNERSHIP
//   The reader acquires a block, fills and parses it, and transfers ownership
//   with a successful push. Each stage owns the PacketView it popped until it
//   pushes it downstream. Every packet that enters the pipeline - FORWARD or
//   DROP - reaches the writer, which writes FORWARD packets and releases the
//   block exactly once. Blocks that never enter the pipeline (EOF, read error,
//   parse failure) are kept by the reader as a "spare" and reused for the next
//   read, so the reader never pushes onto the free list; the engine returns
//   the final spare after all threads have been joined.
//
// SHUTDOWN (graceful; close propagates downstream)
//   1. Reader stops at EOF, on error, or when requestStop()/stop() is called,
//      then closes the LB input queues (it is their only producer).
//   2. Each LB drains its input until closed+empty, then closes its worker
//      queues (it is their only producer).
//   3. Each worker drains, processes and forwards everything, then closes its
//      writer queue.
//   4. The writer drains every writer queue until all are closed+empty.
//   5. waitForCompletion() joins in the same order, verifies no residual
//      packets, returns the reader's spare block and closes the output file.
//   No stage relies on sleeps or on observing "all queues empty" at one
//   instant; termination is decided per queue by closed+drained.
//
// LIFECYCLE: single-use. initialize() -> processFile() (or start() + external
// pushes + waitForCompletion()) -> finished. stop() and requestStop() are
// idempotent and may be called from another thread.
// ============================================================================
class DPIEngine {
public:
    struct Config {
        int num_load_balancers = 1;
        int workers_per_lb = 1;
        std::string rules_file;
        bool verbose = false;
    };

    struct PipelineStats {
        uint64_t packets_read;         // PCAP records read by the reader
        uint64_t parse_errors;         // records rejected by the parser (not forwarded)
        uint64_t reader_rejected;      // parsed packets an LB queue refused (expected 0)
        uint64_t stage_rejected;       // LB->worker and worker->writer pushes refused (expected 0;
                                       // such a packet's block cannot be released and stays outstanding)
        uint64_t packets_processed;    // packets that reached the writer
        uint64_t bytes_processed;
        uint64_t packets_forwarded;    // written to the output file
        uint64_t packets_dropped;      // blocked by rules
        uint64_t write_errors;         // FORWARD packets whose write failed
        uint64_t residual_packets;     // packets found in a queue after join (expected 0)
        uint64_t buffers_outstanding;  // pool blocks not returned (meaningful after completion)
        uint64_t invalid_releases;     // double/out-of-range releases detected by the pool
        PcapReader::ReadStatus reader_status;
    };

    explicit DPIEngine(Config config);
    ~DPIEngine();

    DPIEngine(const DPIEngine&) = delete;
    DPIEngine& operator=(const DPIEngine&) = delete;

    bool initialize();

    // Process input file and write output file. Returns true only if the
    // whole input was read without error, the run was not stopped early, and
    // every forwarded packet was written.
    bool processFile(const std::string& input_file, const std::string& output_file);

    // Starts writer, workers and load balancers (no reader). Used by
    // processFile(); may also be used with externally fed LB queues. In that
    // mode the feeding thread is the LB queues' producer (and the pool's
    // acquirer): it must have finished pushing before waitForCompletion() or
    // stop() runs, i.e. call them on the feeding thread or after joining it.
    void start();

    // Asynchronously ask the reader to stop ingesting. Packets already
    // ingested are still processed. Thread-safe, idempotent.
    void requestStop() noexcept;

    // requestStop() + waitForCompletion(). Thread-safe, idempotent.
    void stop();

    // Ordered drain and join (see class comment). Thread-safe, idempotent.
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
    [[nodiscard]] PipelineStats getPipelineStats() const noexcept;
    void printStatus() const;

    // Point-in-time view of every pipeline stage (queue depth and closed flag,
    // thread running flag, counters, pool occupancy) for stall diagnosis.
    // Reads only atomics and takes no lock, so it may be called from any
    // thread while the pipeline runs (after initialize() has returned and
    // before the engine is destroyed). Values from different stages are not
    // a consistent snapshot.
    [[nodiscard]] std::string diagnosticSnapshot();

    [[nodiscard]] RuleManager& getRuleManager() noexcept { return *rule_manager_; }
    [[nodiscard]] const Config& getConfig() const noexcept { return config_; }
    [[nodiscard]] bool isRunning() const noexcept { return running_.load(std::memory_order_acquire); }

    // Pipeline components (for tests and external feeding via start()).
    [[nodiscard]] LBManager* getLBManager() noexcept { return lb_manager_.get(); }
    [[nodiscard]] WorkerManager* getWorkerManager() noexcept { return worker_manager_.get(); }
    [[nodiscard]] PacketBufferPool& getPacketPool() noexcept { return packet_pool_; }

private:
    enum class State { CREATED, INITIALIZED, RUNNING, FINISHED };

    Config config_;

    // Core memory pool
    PacketBufferPool packet_pool_;

    std::unique_ptr<RuleManager> rule_manager_;
    std::unique_ptr<GlobalConnectionTable> global_conn_table_;

    // Thread pools
    std::unique_ptr<WorkerManager> worker_manager_;
    std::unique_ptr<LBManager> lb_manager_;

    // Output handling (one Worker-to-Writer SPSC queue per worker)
    std::vector<std::unique_ptr<PacketQueue>> worker_to_writer_queues_;
    std::vector<PacketQueue*> raw_writer_queues_;

    std::thread output_thread_;
    std::ofstream output_file_;
    std::vector<char> output_buffer_;

    // Input (opened by processFile on the calling thread, then owned by the
    // reader thread until it is joined).
    PcapReader pcap_reader_;
    std::thread reader_thread_;
    int32_t reader_spare_block_ = -1;

    // Reader-thread counters
    std::atomic<uint64_t> packets_read_{0};
    std::atomic<uint64_t> parse_errors_{0};
    std::atomic<uint64_t> reader_rejected_{0};
    std::atomic<PcapReader::ReadStatus> reader_status_{PcapReader::ReadStatus::NOT_OPEN};

    // Writer-thread counters
    std::atomic<uint64_t> total_packets_{0};
    std::atomic<uint64_t> total_bytes_{0};
    std::atomic<uint64_t> forwarded_packets_{0};
    std::atomic<uint64_t> dropped_packets_{0};
    std::atomic<uint64_t> write_errors_{0};

    // Set once by waitForCompletion() after all joins.
    std::atomic<uint64_t> residual_packets_{0};

    // Control
    std::mutex lifecycle_mutex_;
    State state_ = State::CREATED;
    std::atomic<bool> running_{false};
    std::atomic<bool> stop_requested_{false};

    // Thread routines
    void outputThreadFunc();
    void readerThreadFunc();

    void startLocked();
    void waitForCompletionLocked();
    // Undoes a start-up interrupted by an exception (thread creation failed).
    void abortStartLocked() noexcept;

    void handleOutput(const PacketView& view) noexcept;
    bool writeOutputHeader(const PcapGlobalHeader& header);
    bool writeOutputPacket(const PacketView& view) noexcept;
};

} // namespace Aegis

#endif // DPI_ENGINE_H
