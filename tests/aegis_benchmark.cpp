// Aegis reproducible benchmark suite.
//
// Every benchmark: W warm-up repetitions (discarded) followed by R measured,
// independent repetitions. Each repetition produces one value (e.g. items/s
// or ns/op); the summary (min/median/mean/stddev/95% CI) is computed across
// repetitions. Latency percentiles are computed over individually timed
// operations pooled from all measured repetitions and are labelled as such.
//
// Usage: aegis_benchmark [--quick] [--warmup N] [--reps N] [--scale F]
//                        [--only name[,name...]] [--pin CPU_A,CPU_B]
//                        [--json PATH] [--csv PATH]
//                        [--lbs N] [--workers N] [--flows N]
//                        [--keep-output]

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iomanip>
#include <iostream>
#include <map>
#include <mutex>
#include <stdexcept>
#include <sstream>
#include <string>
#include <thread>
#include <type_traits>
#include <vector>

#include "lock_free_queue.h"
#include "packet_pool.h"
#include "packet_parser.h"
#include "pcap_reader.h"
#include "rule_manager.h"
#include "dpi_engine.h"
#include "sni_extractor.h"

#include "alloc_counter.h"
#include "bench_env.h"
#include "test_support.h"

using namespace Aegis;
using namespace AegisBench;
using AegisTest::FrameSpec;

namespace {

// ---------------------------------------------------------------- options

struct Options {
    int warmup = 5;
    int reps = 10;
    double scale = 1.0;
    bool quick = false;
    std::vector<std::string> only;
    int pin_a = -1, pin_b = -1;
    std::string json_path, csv_path;
    int lbs = 1, workers = 2;
    size_t flows = 20000;
    bool keep_output = false;
};

bool wants(const Options& o, const std::string& name) {
    if (o.only.empty()) return true;
    for (const auto& f : o.only) {
        if (name.rfind(f, 0) == 0) return true;
    }
    return false;
}

uint64_t scaledCount(const Options& o, uint64_t full, uint64_t quick) {
    const double v = static_cast<double>(o.quick ? quick : full) * o.scale;
    return std::max<uint64_t>(1, static_cast<uint64_t>(v));
}

// Prevents the optimiser from discarding benchmarked work.
template <typename T>
inline void doNotOptimize(T const& value) {
#if defined(__GNUC__) || defined(__clang__)
    asm volatile("" : : "r,m"(value) : "memory");
#else
    static volatile T sink;
    sink = value;
#endif
}

// ---------------------------------------------------------------- results

struct Result {
    std::string name;
    std::string unit;
    std::string description;
    bool higher_is_better = true;
    bool ok = true;
    std::string error;
    int warmup = 0;
    std::vector<double> values;               // one per measured repetition
    std::vector<double> op_samples_ns;        // individually timed ops (pooled)
    std::vector<std::pair<std::string, double>> extra;
    std::vector<std::pair<std::string, std::string>> notes;
};

struct PinState {
    // Written by the benchmark's producer and consumer threads when pinning
    // fails, so every access after threads exist goes through `mutex`.
    std::mutex mutex;
    std::string description = "disabled";
};

std::vector<Result> g_results;
PinState g_pin;
// Main thread's affinity before --pin, restored before the pipeline benchmark.
SavedAffinity g_main_affinity;

void pinOrNote(int cpu, const char* role) {
    if (cpu < 0) return;
    std::string why;
    if (!pinCurrentThread(cpu, why)) {
        // Benchmarks continue unpinned; the failure is reported.
        static std::atomic<bool> reported{false};
        if (!reported.exchange(true)) {
            std::cerr << "[affinity] could not pin " << role << " thread to CPU " << cpu << ": " << why << std::endl;
        }
        std::lock_guard<std::mutex> lock(g_pin.mutex);
        g_pin.description = "requested but failed: " + why;
    }
}

std::string pinDescription() {
    std::lock_guard<std::mutex> lock(g_pin.mutex);
    return g_pin.description;
}

// Runs `once` warmup+reps times; `once` returns the per-repetition value or
// throws std::runtime_error to mark the measurement failed.
void runReps(const Options& o, Result& r, const std::function<double(bool measured)>& once) {
    r.warmup = o.warmup;
    try {
        for (int i = 0; i < o.warmup; ++i) (void)once(false);
        for (int i = 0; i < o.reps; ++i) r.values.push_back(once(true));
    } catch (const std::exception& ex) {
        r.ok = false;
        r.error = ex.what();
    }
}

void check(bool cond, const char* what) {
    if (!cond) throw std::runtime_error(std::string("correctness check failed: ") + what);
}

// ---------------------------------------------------------------- A: SPSC throughput

template <typename Item, size_t Cap>
void benchSpscThroughput(const Options& o, const std::string& name, const std::string& desc) {
    Result r;
    r.name = name;
    r.unit = "items/s";
    r.description = desc;
    const uint64_t n = scaledCount(o, 10'000'000, 200'000);
    double full_retries_total = 0, empty_retries_total = 0;
    int measured = 0;

    runReps(o, r, [&](bool is_measured) {
        auto q = std::make_unique<LockFreeSPSCQueue<Item, Cap>>();
        std::atomic<int> ready{0};
        std::atomic<bool> go{false};
        uint64_t full_retries = 0, empty_retries = 0, end_ns = 0;
        bool order_ok = true;

        std::thread producer([&] {
            pinOrNote(o.pin_a, "producer");
            Item it{};
            ready.fetch_add(1);
            while (!go.load(std::memory_order_acquire)) cpuRelax();
            for (uint64_t i = 0; i < n; ++i) {
                if constexpr (std::is_same<Item, uint64_t>::value) {
                    it = i;
                } else {
                    it.block_idx = static_cast<uint32_t>(i);
                }
                while (!q->tryPush(it)) {
                    ++full_retries;
                    cpuRelax();
                }
            }
        });
        std::thread consumer([&] {
            pinOrNote(o.pin_b, "consumer");
            Item it{};
            ready.fetch_add(1);
            while (!go.load(std::memory_order_acquire)) cpuRelax();
            for (uint64_t i = 0; i < n; ++i) {
                while (!q->tryPop(it)) {
                    ++empty_retries;
                    cpuRelax();
                }
                if constexpr (std::is_same<Item, uint64_t>::value) {
                    if (it != i) order_ok = false;
                } else {
                    if (it.block_idx != static_cast<uint32_t>(i)) order_ok = false;
                }
            }
            end_ns = steadyNowNs();
        });
        while (ready.load() < 2) cpuRelax();
        const uint64_t start_ns = steadyNowNs();
        go.store(true, std::memory_order_release);
        producer.join();
        consumer.join();
        check(order_ok, "SPSC FIFO order / no loss / no duplication");
        if (is_measured) {
            full_retries_total += static_cast<double>(full_retries);
            empty_retries_total += static_cast<double>(empty_retries);
            ++measured;
        }
        return static_cast<double>(n) / (static_cast<double>(end_ns - start_ns) * 1e-9);
    });
    r.extra.push_back({"items_per_rep", static_cast<double>(n)});
    r.extra.push_back({"queue_capacity", static_cast<double>(Cap)});
    r.extra.push_back({"item_size_bytes", static_cast<double>(sizeof(Item))});
    if (measured > 0) {
        r.extra.push_back({"full_retries_per_item", full_retries_total / measured / static_cast<double>(n)});
        r.extra.push_back({"empty_retries_per_item", empty_retries_total / measured / static_cast<double>(n)});
    }
    g_results.push_back(std::move(r));
}

// ---------------------------------------------------------------- B: SPSC op latency

void benchSpscOpLatency(const Options& o) {
    // Separate pass so per-op timestamps do not distort the throughput runs.
    // Only the duration of a single tryPush/tryPop call that SUCCEEDED is
    // recorded; time spent retrying on a full/empty queue is excluded.
    const uint64_t n = scaledCount(o, 2'000'000, 100'000);
    constexpr uint64_t kSampleEvery = 16;

    for (int side = 0; side < 2; ++side) {
        Result r;
        r.name = side == 0 ? "spsc_push_latency_contended" : "spsc_pop_latency_contended";
        r.unit = "ns/op (per-rep median)";
        r.higher_is_better = false;
        r.description = std::string("Duration of one successful ") + (side == 0 ? "tryPush" : "tryPop") +
                        " while the other side runs concurrently (uint64_t, capacity 1024). Excludes retry/wait "
                        "time; includes one timer read pair (see timer_overhead_ns).";
        std::vector<double> pooled;
        runReps(o, r, [&](bool is_measured) {
            LockFreeSPSCQueue<uint64_t, 1024> q;
            std::vector<uint64_t> push_ticks, pop_ticks;
            push_ticks.reserve(n / kSampleEvery + 1);
            pop_ticks.reserve(n / kSampleEvery + 1);
            std::atomic<bool> go{false};
            bool order_ok = true;
            std::thread producer([&] {
                pinOrNote(o.pin_a, "producer");
                while (!go.load(std::memory_order_acquire)) cpuRelax();
                for (uint64_t i = 0; i < n; ++i) {
                    if (i % kSampleEvery == 0) {
                        for (;;) {
                            const uint64_t t0 = fineNow();
                            const bool ok = q.tryPush(i);
                            const uint64_t t1 = fineNow();
                            if (ok) { push_ticks.push_back(t1 - t0); break; }
                            cpuRelax();
                        }
                    } else {
                        while (!q.tryPush(i)) cpuRelax();
                    }
                }
            });
            std::thread consumer([&] {
                pinOrNote(o.pin_b, "consumer");
                while (!go.load(std::memory_order_acquire)) cpuRelax();
                uint64_t v = 0;
                for (uint64_t i = 0; i < n; ++i) {
                    if (i % kSampleEvery == 0) {
                        for (;;) {
                            const uint64_t t0 = fineNow();
                            const bool ok = q.tryPop(v);
                            const uint64_t t1 = fineNow();
                            if (ok) { pop_ticks.push_back(t1 - t0); break; }
                            cpuRelax();
                        }
                    } else {
                        while (!q.tryPop(v)) cpuRelax();
                    }
                    if (v != i) order_ok = false;
                }
            });
            go.store(true, std::memory_order_release);
            producer.join();
            consumer.join();
            check(order_ok, "SPSC FIFO order");
            auto& ticks = side == 0 ? push_ticks : pop_ticks;
            std::vector<double> ns;
            ns.reserve(ticks.size());
            for (uint64_t t : ticks) ns.push_back(ticksToNs(t));
            if (is_measured) pooled.insert(pooled.end(), ns.begin(), ns.end());
            return summarize(ns).median;
        });
        r.op_samples_ns = std::move(pooled);
        r.extra.push_back({"ops_per_rep", static_cast<double>(n)});
        r.extra.push_back({"sample_every", static_cast<double>(kSampleEvery)});
        g_results.push_back(std::move(r));
    }

    // Uncontended cost, amortised over batches (no per-op timer reads).
    Result r;
    r.name = "spsc_push_pop_uncontended";
    r.unit = "ns/op";
    r.higher_is_better = false;
    r.description = "Single thread: batches of 512 tryPush followed by 512 tryPop on a hot queue "
                    "(uint64_t, capacity 1024); batch time / ops.";
    const uint64_t batches = scaledCount(o, 20'000, 500);
    runReps(o, r, [&](bool) {
        LockFreeSPSCQueue<uint64_t, 1024> q;
        uint64_t sum = 0, v = 0;
        const uint64_t t0 = steadyNowNs();
        for (uint64_t b = 0; b < batches; ++b) {
            for (uint64_t i = 0; i < 512; ++i) (void)q.tryPush(b + i);
            for (uint64_t i = 0; i < 512; ++i) { (void)q.tryPop(v); sum += v; }
        }
        const uint64_t t1 = steadyNowNs();
        doNotOptimize(sum);
        check(q.empty(), "queue empty after batches");
        return static_cast<double>(t1 - t0) / static_cast<double>(batches * 1024);
    });
    g_results.push_back(std::move(r));
}

// ---------------------------------------------------------------- C: pool

void benchPool(const Options& o) {
    PacketBufferPool pool; // 128+ MiB allocated once, outside the timed region
    {
        Result r;
        r.name = "pool_acquire_release_cycle";
        r.unit = "ns/cycle";
        r.higher_is_better = false;
        r.description = "Single thread: acquireBlock() immediately followed by releaseBlock().";
        const uint64_t n = scaledCount(o, 5'000'000, 100'000);
        runReps(o, r, [&](bool) {
            uint64_t sum = 0;
            const uint64_t t0 = steadyNowNs();
            for (uint64_t i = 0; i < n; ++i) {
                const int32_t idx = pool.acquireBlock();
                sum += static_cast<uint64_t>(idx);
                pool.releaseBlock(static_cast<uint32_t>(idx));
            }
            const uint64_t t1 = steadyNowNs();
            doNotOptimize(sum);
            check(pool.getOutstandingCount() == 0 && pool.getInvalidReleaseCount() == 0, "pool balanced");
            return static_cast<double>(t1 - t0) / static_cast<double>(n);
        });
        r.extra.push_back({"cycles_per_rep", static_cast<double>(n)});
        g_results.push_back(std::move(r));
    }
    {
        Result r;
        r.name = "pool_batch_acquire_release";
        r.unit = "ns/cycle";
        r.higher_is_better = false;
        r.description = "Single thread: acquire 512 blocks, touch first byte, release all 512 (rotates the FIFO free list).";
        const uint64_t batches = scaledCount(o, 10'000, 200);
        std::vector<int32_t> held(512);
        runReps(o, r, [&](bool) {
            const uint64_t t0 = steadyNowNs();
            for (uint64_t b = 0; b < batches; ++b) {
                for (auto& h : held) {
                    h = pool.acquireBlock();
                    pool.getBlockData(static_cast<uint32_t>(h))[0] = static_cast<uint8_t>(b);
                }
                for (auto h : held) pool.releaseBlock(static_cast<uint32_t>(h));
            }
            const uint64_t t1 = steadyNowNs();
            check(pool.getOutstandingCount() == 0, "pool balanced");
            return static_cast<double>(t1 - t0) / static_cast<double>(batches * held.size());
        });
        g_results.push_back(std::move(r));
    }
}

// ---------------------------------------------------------------- D: parser

void benchParser(const Options& o) {
    struct Fixture { std::string name; std::vector<uint8_t> frame; bool tcp, udp; };
    std::vector<Fixture> fixtures;
    {
        FrameSpec s; s.src_ip = AegisTest::ipv4(192, 168, 1, 10); s.dst_ip = AegisTest::ipv4(93, 184, 216, 34);
        s.src_port = 51000; s.dst_port = 443; s.tcp_flags = AegisTest::Flags::SYN;
        fixtures.push_back({"tcp_syn", AegisTest::buildFrame(s), true, false});
        s.tcp_flags = AegisTest::Flags::PSH | AegisTest::Flags::ACK;
        s.payload = AegisTest::tlsClientHello("www.example-benchmark-host.com");
        fixtures.push_back({"tls_client_hello", AegisTest::buildFrame(s), true, false});
        s.dst_port = 80; s.payload = AegisTest::httpGet("www.example-benchmark-host.com");
        fixtures.push_back({"http_get", AegisTest::buildFrame(s), true, false});
        FrameSpec u; u.protocol = AegisTest::Proto::UDP; u.src_ip = s.src_ip; u.dst_ip = AegisTest::ipv4(8, 8, 8, 8);
        u.src_port = 53000; u.dst_port = 53; u.payload = AegisTest::dnsQuery("www.example-benchmark-host.com");
        fixtures.push_back({"dns_query", AegisTest::buildFrame(u), false, true});
    }
    const uint64_t n = scaledCount(o, 5'000'000, 100'000);
    for (const auto& f : fixtures) {
        Result r;
        r.name = "parser_" + f.name;
        r.unit = "ns/packet";
        r.higher_is_better = false;
        r.description = "PacketParser::parse() on a validated " + f.name + " frame (" +
                        std::to_string(f.frame.size()) + " bytes); result fields folded into a checksum.";
        // Validate before measuring.
        PacketView v;
        if (!PacketParser::parse(0, f.frame.data(), f.frame.size(), 1, 2, v) || v.has_tcp != f.tcp ||
            v.has_udp != f.udp || !v.has_ip) {
            r.ok = false;
            r.error = "fixture failed validation";
            g_results.push_back(std::move(r));
            continue;
        }
        runReps(o, r, [&](bool) {
            uint64_t acc = 0;
            PacketView view;
            const uint64_t t0 = steadyNowNs();
            for (uint64_t i = 0; i < n; ++i) {
                // block_idx varies so the call cannot be hoisted out of the loop.
                PacketParser::parse(static_cast<uint32_t>(i), f.frame.data(), f.frame.size(), 1, 2, view);
                acc += view.payload_length + view.tuple.src_port + view.block_idx;
            }
            const uint64_t t1 = steadyNowNs();
            doNotOptimize(acc);
            return static_cast<double>(t1 - t0) / static_cast<double>(n);
        });
        g_results.push_back(std::move(r));
    }
}

// ---------------------------------------------------------------- E: rules

void benchRules(const Options& o) {
    RuleManager rm;
    for (int i = 0; i < 1000; ++i) rm.blockDomain("blocked-host-" + std::to_string(i) + ".example.net");
    for (int i = 0; i < 50; ++i) rm.blockDomain("*.wild" + std::to_string(i) + ".example.org");
    for (int i = 0; i < 200; ++i) rm.blockIP(AegisTest::ipv4(203, 0, 113, static_cast<uint8_t>(i)));
    for (int i = 0; i < 20; ++i) rm.blockSubnet("100." + std::to_string(64 + i) + ".0.0/16");
    rm.blockPort(6666);

    struct Case { std::string name; uint32_t ip; uint16_t port; std::string domain; bool expect_block; };
    const std::vector<Case> cases = {
        {"allow_long_domain", AegisTest::ipv4(10, 0, 0, 1), 443, "an-allowed-and-fairly-long-hostname.example.com", false},
        {"block_exact_ip", AegisTest::ipv4(203, 0, 113, 77), 443, "", true},
        {"block_cidr", AegisTest::ipv4(100, 70, 1, 1), 443, "", true},
        {"block_exact_domain", AegisTest::ipv4(10, 0, 0, 1), 443, "blocked-host-777.example.net", true},
        {"block_wildcard_domain", AegisTest::ipv4(10, 0, 0, 1), 443, "Deep.Sub.WILD49.example.org", true},
    };
    const uint64_t n = scaledCount(o, 2'000'000, 50'000);
    for (const auto& c : cases) {
        for (int variant = 0; variant < 2; ++variant) {
            Result r;
            r.name = std::string(variant == 0 ? "rules_reader_check_" : "rules_shouldBlock_") + c.name;
            r.unit = "ns/lookup";
            r.higher_is_better = false;
            r.description = variant == 0
                ? "RuleReader::check() (worker hot path: cached snapshot, allocation-free). Rule set: 1000 exact "
                  "domains, 50 wildcards, 200 IPs, 20 CIDRs, 1 port."
                : "RuleManager::shouldBlock() (diagnostic path: shared_ptr atomic_load + detail string on match).";
            RuleReader rr(&rm);
            const bool got = variant == 0 ? rr.check(c.ip, c.port, AppType::HTTPS, c.domain).has_value()
                                          : rm.shouldBlock(c.ip, c.port, AppType::HTTPS, c.domain).has_value();
            if (got != c.expect_block) {
                r.ok = false;
                r.error = "unexpected match result";
                g_results.push_back(std::move(r));
                continue;
            }
            runReps(o, r, [&](bool) {
                uint64_t hits = 0;
                const uint64_t t0 = steadyNowNs();
                for (uint64_t i = 0; i < n; ++i) {
                    if (variant == 0) {
                        hits += rr.check(c.ip, c.port, AppType::HTTPS, c.domain).has_value();
                    } else {
                        hits += rm.shouldBlock(c.ip, c.port, AppType::HTTPS, c.domain).has_value();
                    }
                }
                const uint64_t t1 = steadyNowNs();
                check(hits == (c.expect_block ? n : 0), "lookup result stable");
                return static_cast<double>(t1 - t0) / static_cast<double>(n);
            });
            if (AegisTest::AllocCounter::available()) {
                AegisTest::AllocScope scope;
                for (int i = 0; i < 1000; ++i) {
                    if (variant == 0) (void)rr.check(c.ip, c.port, AppType::HTTPS, c.domain);
                    else (void)rm.shouldBlock(c.ip, c.port, AppType::HTTPS, c.domain);
                }
                r.extra.push_back({"heap_allocations_per_lookup", static_cast<double>(scope.finish()) / 1000.0});
            } else {
                r.notes.push_back({"heap_allocations_per_lookup", "not measured (allocation counter disabled)"});
            }
            g_results.push_back(std::move(r));
        }
    }
}

// ---------------------------------------------------------------- F: pipeline

void benchPipeline(const Options& o) {
    AegisTest::CorpusOptions copt;
    copt.num_flows = o.quick ? 300 : static_cast<size_t>(static_cast<double>(o.flows) * o.scale);
    copt.data_packets_per_flow = 10;
    const auto corpus = AegisTest::generateCorpus(copt);
    uint64_t exp_fwd = 0, exp_drop = 0, exp_bad = 0, bytes = 0;
    for (const auto& c : corpus) {
        bytes += c.record.data.size();
        if (!c.parse_ok) ++exp_bad;
        else if (c.expect_drop) ++exp_drop;
        else ++exp_fwd;
    }
    // A directory private to this invocation: concurrent runs (ctest -j, or
    // two benchmarks at once) must not truncate or delete each other's files.
    std::filesystem::path work_dir;
    try {
        work_dir = AegisTest::makeUniqueTempDir("bench");
    } catch (const std::exception& ex) {
        Result r; r.name = "pipeline"; r.ok = false; r.error = ex.what();
        g_results.push_back(std::move(r));
        return;
    }
    const std::string in = (work_dir / "bench_corpus.pcap").string();
    const std::string out = (work_dir / "bench_corpus_out.pcap").string();
    if (!AegisTest::writePcap(in, AegisTest::corpusRecords(corpus))) {
        Result r; r.name = "pipeline"; r.ok = false; r.error = "could not write corpus to " + in;
        g_results.push_back(std::move(r));
        std::error_code ec;
        std::filesystem::remove_all(work_dir, ec);
        return;
    }

    // F1: I/O + parse only (no threads): how much of the end-to-end time is
    // reading the PCAP (from the OS page cache after warm-up) and parsing.
    {
        Result r;
        r.name = "pcap_read_parse_only";
        r.unit = "packets/s";
        r.description = "Single thread: PcapReader::readNextPacket + PacketParser::parse over the corpus file "
                        "(file served from OS page cache after warm-up). Baseline for the I/O share of the pipeline.";
        std::vector<uint8_t> buf(PacketBufferPool::BlockSize);
        runReps(o, r, [&](bool) {
            PcapReader reader;
            if (!reader.open(in)) throw std::runtime_error("open failed");
            uint32_t s = 0, us = 0, len = 0;
            uint64_t count = 0, parsed = 0;
            PacketView v;
            const uint64_t t0 = steadyNowNs();
            while (reader.readNextPacket(buf.data(), buf.size(), s, us, len)) {
                ++count;
                parsed += PacketParser::parse(0, buf.data(), len, s, us, v);
            }
            const uint64_t t1 = steadyNowNs();
            check(count == corpus.size() && parsed == corpus.size() - exp_bad, "read/parse counts");
            return static_cast<double>(count) / (static_cast<double>(t1 - t0) * 1e-9);
        });
        g_results.push_back(std::move(r));
    }

    // F2: full pipeline.
    {
        Result r;
        r.name = "pipeline_end_to_end";
        r.unit = "packets/s";
        std::ostringstream d;
        d << "DPIEngine::processFile(): reader -> " << o.lbs << " LB -> " << o.lbs * o.workers
          << " workers -> writer, rules installed, output PCAP written. Includes thread start/join and file I/O. "
             "Offline PCAP replay on a shared machine; not representative of NIC/exchange traffic.";
        r.description = d.str();
        // The engine's threads inherit this thread's affinity (Linux), so a
        // --pin of the main thread must not leak into the pipeline.
        if (o.pin_a >= 0) {
            std::string why;
            if (!restoreThreadAffinity(g_main_affinity, why)) {
                std::cerr << "[affinity] could not restore the main thread's affinity before the pipeline: "
                          << why << std::endl;
            }
        }
        const int allowed = currentThreadCpuCount(), original = savedAffinityCpuCount(g_main_affinity);
        if (allowed >= 0 && original >= 0 && allowed != original) {
            r.ok = false;
            r.error = "pipeline threads would inherit a restricted CPU affinity (" + std::to_string(allowed) +
                      " of " + std::to_string(original) + " CPUs)";
        }
        uint64_t last_fwd = 0, last_drop = 0, last_err = 0;
        if (r.ok) runReps(o, r, [&](bool) {
            DPIEngine::Config cfg;
            cfg.num_load_balancers = o.lbs;
            cfg.workers_per_lb = o.workers;
            DPIEngine engine(cfg);
            if (!engine.initialize()) throw std::runtime_error("initialize failed");
            AegisTest::installCorpusRules(engine.getRuleManager());
            const uint64_t t0 = steadyNowNs();
            const bool ok = engine.processFile(in, out);
            const uint64_t t1 = steadyNowNs();
            const auto s = engine.getPipelineStats();
            check(ok, "processFile succeeded");
            check(s.packets_read == corpus.size(), "all packets read");
            check(s.parse_errors == exp_bad, "parse errors match oracle");
            check(s.packets_forwarded == exp_fwd, "forwarded matches oracle");
            check(s.packets_dropped == exp_drop, "dropped matches oracle");
            check(s.buffers_outstanding == 0 && s.invalid_releases == 0 && s.residual_packets == 0,
                  "buffer lifecycle balanced");
            last_fwd = s.packets_forwarded; last_drop = s.packets_dropped; last_err = s.parse_errors;
            return static_cast<double>(s.packets_read) / (static_cast<double>(t1 - t0) * 1e-9);
        });
        r.extra.push_back({"packets", static_cast<double>(corpus.size())});
        r.extra.push_back({"bytes", static_cast<double>(bytes)});
        r.extra.push_back({"flows", static_cast<double>(copt.num_flows)});
        r.extra.push_back({"forwarded", static_cast<double>(last_fwd)});
        r.extra.push_back({"dropped", static_cast<double>(last_drop)});
        r.extra.push_back({"parse_errors", static_cast<double>(last_err)});
        r.extra.push_back({"load_balancers", static_cast<double>(o.lbs)});
        r.extra.push_back({"workers", static_cast<double>(o.lbs * o.workers)});
        r.extra.push_back({"pipeline_threads", static_cast<double>(2 + o.lbs + o.lbs * o.workers)});
        r.notes.push_back({"affinity", "pipeline threads are not pinned"});
        g_results.push_back(std::move(r));
    }

    if (!o.keep_output) {
        std::error_code ec;
        std::filesystem::remove_all(work_dir, ec);
    } else {
        std::cerr << "[pipeline] corpus and output kept in " << work_dir.string() << std::endl;
    }
}

// ---------------------------------------------------------------- reporting

void printHuman(const EnvInfo& e, const Options& o) {
    std::cout << "=================================================================\n"
              << " AEGIS BENCHMARK SUITE\n"
              << "=================================================================\n"
              << " cpu            : " << e.cpu_model << "\n"
              << " logical cpus   : " << e.logical_processors << " (hardware_concurrency " << e.hardware_concurrency << ")\n"
              << " os / kernel    : " << e.os << " / " << e.kernel << "\n"
              << " arch           : " << e.arch << "\n"
              << " compiler       : " << e.compiler << ", __cplusplus " << e.cxx_standard << "\n"
              << " build          : " << e.build_type << " [" << e.cxx_flags << "] sanitizer=" << e.sanitizer << "\n"
              << " commit         : " << e.git_sha << " (tracked files dirty at build: " << e.git_dirty << ")\n"
              << " timestamp      : " << e.timestamp_utc << "\n"
              << " timer          : " << e.timer_source << " (" << std::setprecision(4) << e.timer_ns_per_tick
              << " ns/tick, invariant TSC: " << (e.tsc_invariant ? "yes" : "no")
              << ", read-pair overhead " << e.timer_overhead_ns << " ns, steady_clock step "
              << e.steady_clock_resolution_ns << " ns)\n"
              << " affinity       : " << pinDescription() << "\n"
              << " repetitions    : " << o.warmup << " warm-up + " << o.reps << " measured"
              << (o.quick ? " (--quick: reduced sizes, NOT for reporting)" : "") << "\n"
              << "=================================================================\n";

    for (const auto& r : g_results) {
        std::cout << "\n" << r.name << "  [" << r.unit << (r.higher_is_better ? ", higher is better" : ", lower is better") << "]\n";
        std::cout << "  " << r.description << "\n";
        if (!r.ok) {
            std::cout << "  FAILED: " << r.error << "\n";
            continue;
        }
        const Summary s = summarize(r.values);
        std::cout << std::setprecision(4)
                  << "  reps=" << s.n << "  min=" << s.min << "  median=" << s.median << "  mean=" << s.mean
                  << "  stddev=" << s.stddev;
        if (s.has_ci) std::cout << "  95% CI(mean)=[" << s.ci95_low << ", " << s.ci95_high << "]";
        std::cout << "\n";
        if (!r.op_samples_ns.empty()) {
            const Percentiles p = percentiles(r.op_samples_ns);
            std::cout << "  pooled per-op samples=" << p.samples << "  p50=" << p.p50 << " ns  p95=" << p.p95
                      << " ns  p99=" << p.p99 << " ns  p99.9=" << p.p999 << " ns  max=" << p.max << " ns\n";
        }
        for (const auto& kv : r.extra) std::cout << "  " << kv.first << "=" << kv.second << "\n";
        for (const auto& kv : r.notes) std::cout << "  " << kv.first << ": " << kv.second << "\n";
    }
}

bool writeJson(const std::string& path, const EnvInfo& e, const Options& o) {
    std::ofstream f(path, std::ios::trunc);
    if (!f) return false;
    auto str = [](const std::string& s) { return "\"" + jsonEscape(s) + "\""; };
    f << "{\n  \"schema_version\": 1,\n  \"environment\": {\n"
      << "    \"cpu_model\": " << str(e.cpu_model) << ",\n"
      << "    \"logical_processors\": " << e.logical_processors << ",\n"
      << "    \"hardware_concurrency\": " << e.hardware_concurrency << ",\n"
      << "    \"os\": " << str(e.os) << ",\n"
      << "    \"kernel\": " << str(e.kernel) << ",\n"
      << "    \"arch\": " << str(e.arch) << ",\n"
      << "    \"compiler\": " << str(e.compiler) << ",\n"
      << "    \"cplusplus\": " << str(e.cxx_standard) << ",\n"
      << "    \"build_type\": " << str(e.build_type) << ",\n"
      << "    \"cxx_flags\": " << str(e.cxx_flags) << ",\n"
      << "    \"sanitizer\": " << str(e.sanitizer) << ",\n"
      << "    \"git_sha\": " << str(e.git_sha) << ",\n"
      << "    \"git_dirty_at_configure\": " << str(e.git_dirty) << ",\n"
      << "    \"timestamp_utc\": " << str(e.timestamp_utc) << ",\n"
      << "    \"timer_source\": " << str(e.timer_source) << ",\n"
      << "    \"timer_ns_per_tick\": " << jsonNumber(e.timer_ns_per_tick) << ",\n"
      << "    \"tsc_invariant\": " << (e.tsc_invariant ? "true" : "false") << ",\n"
      << "    \"timer_overhead_ns\": " << jsonNumber(e.timer_overhead_ns) << ",\n"
      << "    \"steady_clock_resolution_ns\": " << jsonNumber(e.steady_clock_resolution_ns) << ",\n"
      << "    \"affinity\": " << str(pinDescription()) << "\n  },\n"
      << "  \"parameters\": {\n"
      << "    \"warmup_repetitions\": " << o.warmup << ",\n"
      << "    \"measured_repetitions\": " << o.reps << ",\n"
      << "    \"scale\": " << jsonNumber(o.scale) << ",\n"
      << "    \"quick\": " << (o.quick ? "true" : "false") << ",\n"
      << "    \"pin_cpus\": [" << o.pin_a << ", " << o.pin_b << "],\n"
      << "    \"pipeline_load_balancers\": " << o.lbs << ",\n"
      << "    \"pipeline_workers_per_lb\": " << o.workers << ",\n"
      << "    \"pipeline_flows\": " << o.flows << "\n  },\n"
      << "  \"results\": [\n";
    for (size_t i = 0; i < g_results.size(); ++i) {
        const auto& r = g_results[i];
        const Summary s = summarize(r.values);
        f << "    {\n      \"name\": " << str(r.name) << ",\n"
          << "      \"unit\": " << str(r.unit) << ",\n"
          << "      \"higher_is_better\": " << (r.higher_is_better ? "true" : "false") << ",\n"
          << "      \"ok\": " << (r.ok ? "true" : "false") << ",\n"
          << "      \"error\": " << (r.ok ? "null" : str(r.error)) << ",\n"
          << "      \"description\": " << str(r.description) << ",\n"
          << "      \"warmup_repetitions\": " << r.warmup << ",\n"
          << "      \"successful_repetitions\": " << r.values.size() << ",\n"
          << "      \"values\": [";
        for (size_t k = 0; k < r.values.size(); ++k) f << (k ? ", " : "") << jsonNumber(r.values[k]);
        f << "],\n      \"summary\": {\"min\": " << jsonNumber(r.values.empty() ? NAN : s.min)
          << ", \"median\": " << jsonNumber(r.values.empty() ? NAN : s.median)
          << ", \"mean\": " << jsonNumber(r.values.empty() ? NAN : s.mean)
          << ", \"stddev\": " << jsonNumber(s.n >= 2 ? s.stddev : NAN)
          << ", \"ci95_low\": " << jsonNumber(s.has_ci ? s.ci95_low : NAN)
          << ", \"ci95_high\": " << jsonNumber(s.has_ci ? s.ci95_high : NAN) << "},\n";
        if (!r.op_samples_ns.empty()) {
            const Percentiles p = percentiles(r.op_samples_ns);
            f << "      \"pooled_op_percentiles_ns\": {\"samples\": " << p.samples << ", \"p50\": " << jsonNumber(p.p50)
              << ", \"p95\": " << jsonNumber(p.p95) << ", \"p99\": " << jsonNumber(p.p99)
              << ", \"p999\": " << jsonNumber(p.p999) << ", \"max\": " << jsonNumber(p.max) << "},\n";
        } else {
            f << "      \"pooled_op_percentiles_ns\": null,\n";
        }
        f << "      \"extra\": {";
        for (size_t k = 0; k < r.extra.size(); ++k)
            f << (k ? ", " : "") << str(r.extra[k].first) << ": " << jsonNumber(r.extra[k].second);
        f << "},\n      \"notes\": {";
        for (size_t k = 0; k < r.notes.size(); ++k)
            f << (k ? ", " : "") << str(r.notes[k].first) << ": " << str(r.notes[k].second);
        f << "}\n    }" << (i + 1 < g_results.size() ? "," : "") << "\n";
    }
    f << "  ]\n}\n";
    return static_cast<bool>(f);
}

std::string csvField(const std::string& s) {
    if (s.find_first_of(",\"\n") == std::string::npos) return s;
    std::string out = "\"";
    for (char c : s) { if (c == '"') out += '"'; out += c; }
    return out + "\"";
}

bool writeCsv(const std::string& path, const EnvInfo& e) {
    std::ofstream f(path, std::ios::trunc);
    if (!f) return false;
    f << "name,unit,ok,successful_repetitions,min,median,mean,stddev,ci95_low,ci95_high,p50_ns,p99_ns,"
         "git_sha,timestamp_utc,cpu_model,compiler,build_type\n";
    for (const auto& r : g_results) {
        const Summary s = summarize(r.values);
        const bool has = !r.values.empty();
        Percentiles p;
        if (!r.op_samples_ns.empty()) p = percentiles(r.op_samples_ns);
        auto num = [](bool ok, double v) { return ok ? jsonNumber(v) : std::string(); };
        f << csvField(r.name) << "," << csvField(r.unit) << "," << (r.ok ? "true" : "false") << "," << r.values.size()
          << "," << num(has, s.min) << "," << num(has, s.median) << "," << num(has, s.mean) << ","
          << num(s.n >= 2, s.stddev) << "," << num(s.has_ci, s.ci95_low) << "," << num(s.has_ci, s.ci95_high) << ","
          << num(p.valid, p.p50) << "," << num(p.valid && std::isfinite(p.p99), p.p99) << ","
          << csvField(e.git_sha) << "," << e.timestamp_utc << "," << csvField(e.cpu_model) << ","
          << csvField(e.compiler) << "," << e.build_type << "\n";
    }
    return static_cast<bool>(f);
}

int parseInt(const char* s, const char* flag) {
    char* end = nullptr;
    const long v = std::strtol(s, &end, 10);
    if (!end || *end != '\0') {
        std::cerr << "invalid value for " << flag << ": " << s << std::endl;
        std::exit(2);
    }
    return static_cast<int>(v);
}

} // namespace

int main(int argc, char** argv) {
    Options o;
    bool warmup_set = false, reps_set = false;
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        auto next = [&]() -> const char* {
            if (i + 1 >= argc) { std::cerr << "missing value for " << a << std::endl; std::exit(2); }
            return argv[++i];
        };
        if (a == "--quick") o.quick = true;
        else if (a == "--warmup") { o.warmup = parseInt(next(), "--warmup"); warmup_set = true; }
        else if (a == "--reps") { o.reps = parseInt(next(), "--reps"); reps_set = true; }
        else if (a == "--scale") o.scale = std::atof(next());
        else if (a == "--only") {
            std::stringstream ss(next());
            std::string item;
            while (std::getline(ss, item, ',')) if (!item.empty()) o.only.push_back(item);
        } else if (a == "--pin") {
            const std::string v = next();
            const auto comma = v.find(',');
            o.pin_a = parseInt(v.substr(0, comma).c_str(), "--pin");
            o.pin_b = comma == std::string::npos ? o.pin_a : parseInt(v.substr(comma + 1).c_str(), "--pin");
        } else if (a == "--json") o.json_path = next();
        else if (a == "--csv") o.csv_path = next();
        else if (a == "--lbs") o.lbs = parseInt(next(), "--lbs");
        else if (a == "--workers") o.workers = parseInt(next(), "--workers");
        else if (a == "--flows") o.flows = static_cast<size_t>(parseInt(next(), "--flows"));
        else if (a == "--keep-output") o.keep_output = true;
        else if (a == "--help" || a == "-h") {
            std::cout << "aegis_benchmark [--quick] [--warmup N] [--reps N] [--scale F] [--only a,b]\n"
                         "                [--pin CPU_A,CPU_B] [--json PATH] [--csv PATH]\n"
                         "                [--lbs N] [--workers N] [--flows N] [--keep-output]\n";
            return 0;
        } else {
            std::cerr << "unknown argument: " << a << std::endl;
            return 2;
        }
    }
    if (o.quick) {
        if (!warmup_set) o.warmup = 1;
        if (!reps_set) o.reps = 3;
    }
    if (o.warmup < 0 || o.reps < 1 || o.scale <= 0 || o.lbs < 1 || o.workers < 1 || o.flows < 1) {
        std::cerr << "invalid parameters: need warmup>=0, reps>=1, scale>0, lbs>=1, workers>=1, flows>=1" << std::endl;
        return 2;
    }
    if (o.pin_a >= 0) {
        g_pin.description = "producer->cpu" + std::to_string(o.pin_a) + ", consumer->cpu" + std::to_string(o.pin_b) +
                            ", single-threaded benches->cpu" + std::to_string(o.pin_a);
    }

    const EnvInfo env = collectEnv();
    saveThreadAffinity(g_main_affinity);
    pinOrNote(o.pin_a, "main");

    if (wants(o, "spsc_throughput")) {
        benchSpscThroughput<uint64_t, 65536>(o, "spsc_throughput_u64",
            "Producer and consumer threads transfer N sequence numbers through a capacity-65536 queue; "
            "rate = N / (first push .. last pop). Order verified.");
        benchSpscThroughput<PacketView, 8192>(o, "spsc_throughput_packetview",
            "As above with the pipeline's element type (PacketView) and capacity 8192.");
    }
    if (wants(o, "spsc_latency") || wants(o, "spsc_push") || wants(o, "spsc_pop")) benchSpscOpLatency(o);
    if (wants(o, "pool")) benchPool(o);
    if (wants(o, "parser")) benchParser(o);
    if (wants(o, "rules")) benchRules(o);
    if (wants(o, "pipeline") || wants(o, "pcap")) benchPipeline(o);

    printHuman(env, o);

    int rc = 0;
    if (!o.json_path.empty() && !writeJson(o.json_path, env, o)) {
        std::cerr << "failed to write " << o.json_path << std::endl;
        rc = 1;
    }
    if (!o.csv_path.empty() && !writeCsv(o.csv_path, env)) {
        std::cerr << "failed to write " << o.csv_path << std::endl;
        rc = 1;
    }
    for (const auto& r : g_results) {
        if (!r.ok) rc = 1; // a correctness failure inside a benchmark fails the run
    }
    return rc;
}
