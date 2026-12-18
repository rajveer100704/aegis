#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <initializer_list>
#include <iostream>
#include <iterator>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <sstream>
#include <stdexcept>
#include <streambuf>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include "lock_free_queue.h"
#include "packet_pool.h"
#include "packet_view.h"
#include "packet_parser.h"
#include "connection_tracker.h"
#include "rule_manager.h"
#include "fast_path.h"
#include "load_balancer.h"
#include "dpi_engine.h"
#include "sni_extractor.h"

#include "alloc_counter.h"
#include "test_support.h"

#define AEGIS_ASSERT(expr) \
    do { \
        if (!(expr)) { \
            std::cerr << "Assertion failed: " << #expr << " at " << __FILE__ << ":" << __LINE__ << std::endl; \
            std::abort(); \
        } \
    } while (0)

#define AEGIS_ASSERT_EQ(a, b) \
    do { \
        const auto _va = (a); const auto _vb = (b); \
        if (!(_va == _vb)) { \
            std::cerr << "Assertion failed: " << #a << " == " << #b << " (" << _va << " vs " << _vb \
                      << ") at " << __FILE__ << ":" << __LINE__ << std::endl; \
            std::abort(); \
        } \
    } while (0)

using namespace Aegis;
using namespace AegisTest;

// Portable environment lookup: MSVC deprecates std::getenv (C4996, an error
// under /WX), so use _dupenv_s there instead of suppressing the warning.
static std::string readEnv(const char* name) {
#if defined(_MSC_VER)
    char* buf = nullptr;
    size_t len = 0;
    if (_dupenv_s(&buf, &len, name) != 0 || buf == nullptr) return std::string();
    std::string value(buf);
    std::free(buf);
    return value;
#else
    const char* value = std::getenv(name);
    return value ? std::string(value) : std::string();
#endif
}

// ============================================================================
// Stall watchdog (diagnostics only; never alters test outcomes unless the
// process makes no forward progress). Enabled by AEGIS_TEST_WATCHDOG_SEC.
// ============================================================================
namespace Watchdog {
std::mutex mu;                 // guards `engine` and `label`
DPIEngine* engine = nullptr;   // engine currently running, if any
std::string label;             // current test
std::atomic<uint64_t> progress{0};
// Plain atomic flag polled in short slices. (A condition_variable::wait_for
// would be the usual choice, but libstdc++ 11 implements it with
// pthread_cond_clockwait, which GCC 11's ThreadSanitizer does not intercept;
// TSan then reports a bogus "double lock" of the associated mutex.)
std::atomic<bool> stop_flag{false};

// Sleeps up to `ms`; returns true early if stop was requested.
bool sleepUnlessStopped(int ms) {
    for (int waited = 0; waited < ms; waited += 100) {
        if (stop_flag.load(std::memory_order_acquire)) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    return stop_flag.load(std::memory_order_acquire);
}

void setLabel(const std::string& l) {
    std::lock_guard<std::mutex> lock(mu);
    label = l;
    progress.fetch_add(1);
}

// Registers an initialized engine for the duration of a scope.
struct EngineScope {
    explicit EngineScope(DPIEngine& e) { std::lock_guard<std::mutex> lock(mu); engine = &e; }
    ~EngineScope() {
        std::lock_guard<std::mutex> lock(mu);
        engine = nullptr;
        progress.fetch_add(1);
    }
};

std::string memoryInfo() {
    std::string out;
#if defined(__linux__)
    auto grab = [&](const char* file, std::initializer_list<const char*> keys) {
        std::ifstream f(file);
        std::string line;
        while (std::getline(f, line)) {
            for (const char* k : keys) {
                if (line.rfind(k, 0) == 0) out += "  " + std::string(file) + " " + line + "\n";
            }
        }
    };
    grab("/proc/self/status", {"VmRSS", "VmHWM", "VmSwap", "Threads"});
    grab("/proc/meminfo", {"MemAvailable", "SwapTotal", "SwapFree"});
    grab("/proc/loadavg", {""});
#else
    out = "  (memory info only collected on Linux)\n";
#endif
    return out;
}

std::string snapshot() { // caller holds mu
    return engine ? engine->diagnosticSnapshot() : std::string("(no engine registered)\n");
}

void run(int limit_sec) {
    uint64_t last = progress.load();
    auto last_change = std::chrono::steady_clock::now();
    while (!sleepUnlessStopped(1000)) {
        const uint64_t now_progress = progress.load();
        const auto now = std::chrono::steady_clock::now();
        if (now_progress != last) {
            last = now_progress;
            last_change = now;
            continue;
        }
        if (now - last_change < std::chrono::seconds(limit_sec)) continue;

        std::string first, second, current;
        bool live = false;
        {
            std::lock_guard<std::mutex> lock(mu);
            current = label;
            first = snapshot();
            live = engine && engine->isRunning();
        }
        std::cerr << "\n[watchdog] no test/run completed for " << limit_sec << " s in: " << current
                  << "\n[watchdog] snapshot 1:\n" << first << memoryInfo();
        if (sleepUnlessStopped(10000)) return;
        {
            std::lock_guard<std::mutex> lock(mu);
            second = snapshot();
            live = live && engine && engine->isRunning();
        }
        std::cerr << "[watchdog] snapshot 2 (+10 s):\n" << second << memoryInfo();
        // Only a running pipeline whose state is frozen counts as a stall; with
        // no running engine the test thread itself is busy (corpus generation,
        // output verification) and the watchdog just reports.
        if (!live || progress.load() != last || second != first) {
            std::cerr << (live ? "[watchdog] pipeline state is changing: slow, not stalled; continuing"
                               : "[watchdog] no running pipeline: test thread busy; continuing")
                      << std::endl;
            last = progress.load();
            last_change = std::chrono::steady_clock::now();
            continue;
        }
        std::cerr << "[watchdog] no forward progress between snapshots: aborting" << std::endl;
        std::abort();
    }
}
} // namespace Watchdog

#if defined(AEGIS_SANITIZER_BUILD)
constexpr bool kSanitizer = true;
#else
constexpr bool kSanitizer = false;
#endif

// Sanitizer builds are 5-20x slower; stress sizes are scaled down there.
constexpr uint64_t scaled(uint64_t release_n, uint64_t sanitizer_n) {
    return kSanitizer ? sanitizer_n : release_n;
}

namespace Aegis {
// Test-only access to PacketWorker's private per-packet routine.
struct PacketWorkerTestAccess {
    static PacketAction process(PacketWorker& w, PacketView& v) noexcept { return w.processPacket(v); }
};
} // namespace Aegis

// Test artifacts can be tens of MB; remove them as soon as a test is done.
static void removeArtifacts(std::initializer_list<std::string> paths) {
    for (const auto& p : paths) {
        std::error_code ec;
        std::filesystem::remove(p, ec);
    }
}

static std::vector<uint8_t> legacyMockPacket() {
    FrameSpec s;
    s.src_ip = ipv4(192, 168, 1, 1);
    s.dst_ip = ipv4(10, 0, 0, 1);
    s.src_port = 1234;
    s.dst_port = 443;
    s.tcp_flags = Flags::SYN;
    const char* hello = "Hello TLS!";
    s.payload.assign(hello, hello + 10);
    return buildFrame(s);
}

// ============================================================================
// SPSC queue
// ============================================================================

void testLockFreeQueueBasic() {
    std::cout << "[Test] SPSC queue basic..." << std::endl;
    LockFreeSPSCQueue<int, 4> queue;

    AEGIS_ASSERT(queue.empty());
    AEGIS_ASSERT(queue.size() == 0);

    AEGIS_ASSERT(queue.push(10));
    AEGIS_ASSERT(queue.push(20));
    AEGIS_ASSERT(queue.push(30));
    AEGIS_ASSERT(queue.size() == 3);

    int val = 0;
    AEGIS_ASSERT(queue.pop(val) && val == 10);
    AEGIS_ASSERT(queue.pop(val) && val == 20);
    AEGIS_ASSERT(queue.size() == 1);

    AEGIS_ASSERT(queue.push(40));
    AEGIS_ASSERT(queue.push(50));
    AEGIS_ASSERT(queue.push(60));
    AEGIS_ASSERT(!queue.push(70)); // Bounded capacity of 4 reached

    AEGIS_ASSERT(queue.pop(val) && val == 30);
    AEGIS_ASSERT(queue.pop(val) && val == 40);
    AEGIS_ASSERT(queue.pop(val) && val == 50);
    AEGIS_ASSERT(queue.pop(val) && val == 60);
    AEGIS_ASSERT(queue.empty());
    AEGIS_ASSERT(!queue.pop(val)); // empty pop
}

void testQueueCapacityBoundaries() {
    std::cout << "[Test] SPSC queue capacity boundaries..." << std::endl;
    LockFreeSPSCQueue<int, 1> one;
    AEGIS_ASSERT(one.capacity() == 1);
    AEGIS_ASSERT(one.tryPush(1));
    AEGIS_ASSERT(!one.tryPush(2));
    int v = 0;
    AEGIS_ASSERT(one.tryPop(v) && v == 1);
    AEGIS_ASSERT(!one.tryPop(v));
    AEGIS_ASSERT(one.tryPush(3));
    AEGIS_ASSERT(one.tryPop(v) && v == 3);

    LockFreeSPSCQueue<int, 64> q;
    for (int i = 0; i < 64; ++i) AEGIS_ASSERT(q.tryPush(i));
    AEGIS_ASSERT(q.size() == 64);
    AEGIS_ASSERT(!q.tryPush(64));
    for (int i = 0; i < 64; ++i) AEGIS_ASSERT(q.tryPop(v) && v == i);
    AEGIS_ASSERT(q.empty());
}

void testQueueWraparound() {
    std::cout << "[Test] SPSC queue wraparound / repeated cycles..." << std::endl;
    LockFreeSPSCQueue<uint64_t, 8> q;
    uint64_t next_push = 0, next_pop = 0;
    SplitMix64 rng(7);
    for (int cycle = 0; cycle < 200000; ++cycle) {
        const uint64_t k = 1 + rng.below(8);
        for (uint64_t i = 0; i < k; ++i) {
            if (!q.tryPush(next_push)) break;
            ++next_push;
        }
        const uint64_t m = 1 + rng.below(8);
        uint64_t v = 0;
        for (uint64_t i = 0; i < m && q.tryPop(v); ++i) {
            AEGIS_ASSERT_EQ(v, next_pop);
            ++next_pop;
        }
        AEGIS_ASSERT(q.size() == next_push - next_pop);
    }
    AEGIS_ASSERT(next_push > 400000); // indices wrapped the ring many times
}

void testQueueMoveOnlyOwnership() {
    std::cout << "[Test] SPSC queue move-only ownership on failure..." << std::endl;
    LockFreeSPSCQueue<std::unique_ptr<int>, 2> q;
    AEGIS_ASSERT(q.tryPush(std::make_unique<int>(1)));
    AEGIS_ASSERT(q.tryPush(std::make_unique<int>(2)));
    auto p = std::make_unique<int>(3);
    AEGIS_ASSERT(!q.tryPush(std::move(p)));
    AEGIS_ASSERT(p && *p == 3); // failed push must not consume the argument

    q.close();
    AEGIS_ASSERT(!q.blockingPush(std::move(p)));
    AEGIS_ASSERT(p && *p == 3);

    std::unique_ptr<int> out;
    AEGIS_ASSERT(q.blockingPop(out) && *out == 1);
    AEGIS_ASSERT(q.blockingPop(out) && *out == 2);
    AEGIS_ASSERT(!q.blockingPop(out));
}

void testQueueCloseEmpty() {
    std::cout << "[Test] SPSC queue close on empty..." << std::endl;
    LockFreeSPSCQueue<int, 8> q;
    AEGIS_ASSERT(!q.isClosed());
    AEGIS_ASSERT(!q.drained());
    q.close();
    q.close(); // idempotent
    AEGIS_ASSERT(q.isClosed() && q.isShutdown());
    AEGIS_ASSERT(q.drained());
    int v = 0;
    AEGIS_ASSERT(!q.blockingPop(v));
    AEGIS_ASSERT(!q.tryPush(1));
    AEGIS_ASSERT(!q.blockingPush(1));
}

void testQueueCloseNonEmptyDrains() {
    std::cout << "[Test] SPSC queue close on non-empty drains..." << std::endl;
    LockFreeSPSCQueue<int, 8> q;
    AEGIS_ASSERT(q.push(1) && q.push(2) && q.push(3));
    q.shutdown(); // legacy alias, now graceful
    AEGIS_ASSERT(!q.push(4));
    AEGIS_ASSERT(!q.drained());
    int v = 0;
    AEGIS_ASSERT(q.blockingPop(v) && v == 1);
    AEGIS_ASSERT(q.blockingPop(v) && v == 2);
    AEGIS_ASSERT(q.blockingPop(v) && v == 3);
    AEGIS_ASSERT(!q.blockingPop(v));
    AEGIS_ASSERT(q.drained());
}

void testQueueBlockingPopUnblocksOnClose() {
    std::cout << "[Test] SPSC queue blockingPop unblocks on close..." << std::endl;
    LockFreeSPSCQueue<int, 8> q;
    std::atomic<int> result{-1};
    std::thread consumer([&] {
        int v = 0;
        result.store(q.blockingPop(v) ? 1 : 0);
    });
    // The sleep only makes it likely that the consumer is already waiting;
    // the assertion holds regardless of interleaving.
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    q.close();
    consumer.join();
    AEGIS_ASSERT(result.load() == 0);
}

void testQueueBlockingPushUnblocksOnCancel() {
    std::cout << "[Test] SPSC queue blockingPush unblocks on cancel..." << std::endl;
    LockFreeSPSCQueue<int, 2> q;
    AEGIS_ASSERT(q.push(1) && q.push(2));
    std::atomic<int> result{-1};
    std::thread producer([&] { result.store(q.blockingPush(3) ? 1 : 0); });
    // The sleep only makes it likely that the producer is already waiting;
    // the assertions hold regardless of interleaving (the queue stays full).
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    q.cancel(); // third-thread abort of a producer waiting for capacity
    producer.join();
    AEGIS_ASSERT(result.load() == 0);
    int v = 0;
    AEGIS_ASSERT(q.blockingPop(v) && v == 1);
    AEGIS_ASSERT(q.blockingPop(v) && v == 2);
    AEGIS_ASSERT(!q.blockingPop(v));
}

#if defined(AEGIS_QUEUE_CONTRACT_CHECKS)
namespace {
std::atomic<int> g_queue_violations{0};
void recordQueueViolation(const char*) { g_queue_violations.fetch_add(1); }

// Element whose assignment calls close() on the queue it is being pushed into:
// a deterministic way to place a close() inside an in-progress push.
struct CloseDuringAssign {
    LockFreeSPSCQueue<CloseDuringAssign, 4>* target = nullptr;
    bool use_cancel = false;
    int value = 0;
    CloseDuringAssign& operator=(const CloseDuringAssign& o) {
        if (o.target) {
            if (o.use_cancel) o.target->cancel(); else o.target->close();
        }
        target = nullptr;
        use_cancel = false;
        value = o.value;
        return *this;
    }
};
} // namespace
#endif

void testQueueCloseContract() {
    std::cout << "[Test] SPSC queue close() contract..." << std::endl;
    {   // Producer-side close: everything delivered, completion is final.
        LockFreeSPSCQueue<std::unique_ptr<int>, 4> q;
        AEGIS_ASSERT(q.push(std::make_unique<int>(1)) && q.push(std::make_unique<int>(2)));
        q.close();
        auto rejected = std::make_unique<int>(3);
        AEGIS_ASSERT(!q.push(std::move(rejected)));
        AEGIS_ASSERT(rejected && *rejected == 3); // failed push leaves the argument intact
        AEGIS_ASSERT(!q.blockingPush(std::move(rejected)));
        AEGIS_ASSERT(rejected && *rejected == 3);
        std::unique_ptr<int> out;
        AEGIS_ASSERT(q.blockingPop(out) && *out == 1);
        AEGIS_ASSERT(q.blockingPop(out) && *out == 2);
        AEGIS_ASSERT(!q.blockingPop(out));
        AEGIS_ASSERT(q.drained());
        AEGIS_ASSERT(!q.tryPush(std::make_unique<int>(4)));
        AEGIS_ASSERT(q.drained() && !q.tryPop(out)); // final: nothing can appear
    }
    {   // close() by a third thread after joining the producer, consumer running.
        const uint32_t n = 20000;
        LockFreeSPSCQueue<uint32_t, 16> q;
        uint32_t got = 0;
        std::thread consumer([&] {
            uint32_t v = 0;
            while (q.blockingPop(v)) { AEGIS_ASSERT_EQ(v, got); ++got; }
        });
        std::thread producer([&] { for (uint32_t i = 0; i < n; ++i) AEGIS_ASSERT(q.blockingPush(i)); });
        producer.join();   // happens-before edge required by close()
        q.close();
        consumer.join();
        AEGIS_ASSERT_EQ(got, n);
        AEGIS_ASSERT(q.drained());
    }
#if defined(AEGIS_QUEUE_CONTRACT_CHECKS)
    {   // Checked build: a close() inside an in-progress push is reported
        // deterministically; cancel() and compliant close() calls are not.
        auto previous = queueContractHandler().exchange(&recordQueueViolation);
        g_queue_violations.store(0);

        LockFreeSPSCQueue<CloseDuringAssign, 4> q1;
        CloseDuringAssign e; e.target = &q1; e.value = 7;
        const bool pushed = q1.push(e); // close() runs between closed-check and publish
        AEGIS_ASSERT_EQ(g_queue_violations.load(), 1);
        AEGIS_ASSERT(pushed && q1.isClosed());
        CloseDuringAssign out;
        AEGIS_ASSERT(q1.blockingPop(out) && out.value == 7); // still not destroyed
        AEGIS_ASSERT(!q1.blockingPop(out));

        LockFreeSPSCQueue<CloseDuringAssign, 4> q2;
        CloseDuringAssign c; c.target = &q2; c.use_cancel = true; c.value = 8;
        AEGIS_ASSERT(q2.push(c));      // cancel() is exempt from the precondition
        AEGIS_ASSERT_EQ(g_queue_violations.load(), 1);
        CloseDuringAssign plain; plain.value = 9;
        LockFreeSPSCQueue<CloseDuringAssign, 4> q3;
        AEGIS_ASSERT(q3.push(plain));
        q3.close();                    // compliant: after the last push
        AEGIS_ASSERT_EQ(g_queue_violations.load(), 1);

        queueContractHandler().store(previous);
        std::cout << "  contract checker: overlap reported, compliant close/cancel not reported" << std::endl;
    }
#else
    std::cout << "  (contract checker not compiled in: AEGIS_QUEUE_CONTRACT_CHECKS off; "
                 "overlap-detection part not executed)" << std::endl;
#endif
}

// Regression (PR #1 review): the checked close() must never miss an overlap.
// A third thread races close() against a push and a consumer; the property
// checked on every round is the one the contract check exists for:
//   an element that is stranded (published after the consumer returned
//   false) implies a reported violation.
// The earlier flag+load check violated this when the producer published and
// cleared its flag between close()'s store and its load; against that code
// this test failed in 3 of 3 runs (Windows, MinGW GCC 15, checked build).
void testQueueCloseContractCheckComplete() {
#if defined(AEGIS_QUEUE_CONTRACT_CHECKS)
    const int rounds = static_cast<int>(scaled(20000, 3000));
    std::cout << "[Test] SPSC checked close(): stranded element implies reported violation, "
              << rounds << " racing rounds..." << std::endl;
    auto previous = queueContractHandler().exchange(&recordQueueViolation);
    int reported = 0, stranded = 0, delivered_total = 0;
    for (int i = 0; i < rounds; ++i) {
        LockFreeSPSCQueue<uint32_t, 4> q;
        std::atomic<int> ready{0};
        auto barrier = [&] { ready.fetch_add(1); while (ready.load() < 3) cpuRelax(); };
        const int before = g_queue_violations.load();
        bool pushed = false;
        int delivered = 0;
        std::thread producer([&] { barrier(); pushed = q.tryPush(static_cast<uint32_t>(i)); });
        std::thread closer([&] { barrier(); for (int k = 0; k < (i % 8); ++k) cpuRelax(); q.close(); });
        std::thread consumer([&] { barrier(); uint32_t v; while (q.blockingPop(v)) ++delivered; });
        producer.join(); closer.join(); consumer.join();
        uint32_t v;
        int left = 0;
        while (q.tryPop(v)) ++left;
        const bool violated = g_queue_violations.load() != before;
        AEGIS_ASSERT_EQ(delivered + left, pushed ? 1 : 0);   // never lost or duplicated
        if (left > 0) AEGIS_ASSERT(violated);                  // stranded => reported
        reported += violated ? 1 : 0;
        stranded += left;
        delivered_total += delivered;
    }
    queueContractHandler().store(previous);
    std::cout << "  rounds with reported overlap: " << reported << ", stranded elements: " << stranded
              << " (all reported), delivered: " << delivered_total << std::endl;
#else
    std::cout << "[Test] SPSC checked close() completeness: skipped "
                 "(AEGIS_QUEUE_CONTRACT_CHECKS off)" << std::endl;
#endif
}

void testQueueCancelAccounting() {
    const int rounds = static_cast<int>(scaled(300, 60));
    std::cout << "[Test] SPSC queue cancel() never loses or duplicates, " << rounds << " rounds..." << std::endl;
    SplitMix64 rng(1234);
    uint64_t stranded_total = 0;
    for (int r = 0; r < rounds; ++r) {
        LockFreeSPSCQueue<uint32_t, 8> q;
        const uint64_t cancel_after_spins = rng.below(20000);
        uint32_t accepted = 0;
        std::vector<uint32_t> consumed;
        consumed.reserve(1 << 16);
        std::thread producer([&] {
            for (uint32_t i = 0; i < (1u << 16); ++i) {
                if (!q.blockingPush(i)) break; // cancelled: element i stays with the caller
                accepted = i + 1;
            }
        });
        std::thread consumer([&] {
            uint32_t v = 0;
            while (q.blockingPop(v)) consumed.push_back(v);
        });
        for (uint64_t k = 0; k < cancel_after_spins; ++k) cpuRelax();
        q.cancel();
        producer.join();
        consumer.join();
        // After joining both threads this thread owns the queue: reclaim leftovers.
        uint32_t v = 0;
        uint64_t stranded = 0;
        while (q.pop(v)) { consumed.push_back(v); ++stranded; }
        stranded_total += stranded;
        AEGIS_ASSERT_EQ(consumed.size(), static_cast<size_t>(accepted));
        for (uint32_t i = 0; i < consumed.size(); ++i) AEGIS_ASSERT_EQ(consumed[i], i);
    }
    std::cout << "  elements reclaimed after cancel across all rounds: " << stranded_total << std::endl;
}

void testLockFreeQueueConcurrency() {
    const uint64_t n = scaled(10000000, 300000);
    std::cout << "[Test] SPSC queue concurrent transfer of " << n << " items..." << std::endl;
    LockFreeSPSCQueue<uint64_t, 1024> queue;

    std::thread producer([&] {
        for (uint64_t i = 0; i < n; ++i) {
            AEGIS_ASSERT(queue.blockingPush(i * 2654435761ULL));
        }
        queue.close(); // producer-side close after the last push
    });

    uint64_t received = 0;
    std::thread consumer([&] {
        uint64_t v = 0;
        while (queue.blockingPop(v)) {
            // In-order, no duplicates, no corruption.
            AEGIS_ASSERT_EQ(v, received * 2654435761ULL);
            ++received;
        }
    });

    producer.join();
    consumer.join();
    AEGIS_ASSERT_EQ(received, n);
    AEGIS_ASSERT(queue.empty() && queue.drained());
}

void testQueueCloseRaceNoLoss() {
    const int rounds = static_cast<int>(scaled(400, 60));
    std::cout << "[Test] SPSC queue close/drain race, " << rounds << " rounds..." << std::endl;
    SplitMix64 rng(99);
    for (int r = 0; r < rounds; ++r) {
        LockFreeSPSCQueue<uint32_t, 64> q;
        const uint32_t n = static_cast<uint32_t>(rng.below(5000));
        std::thread producer([&] {
            for (uint32_t i = 0; i < n; ++i) AEGIS_ASSERT(q.blockingPush(i));
            q.close();
        });
        uint32_t got = 0;
        uint32_t v = 0;
        while (q.blockingPop(v)) {
            AEGIS_ASSERT_EQ(v, got);
            ++got;
        }
        producer.join();
        AEGIS_ASSERT_EQ(got, n); // the pre-fix shutdown() could abandon queued items
    }
}

// ============================================================================
// Packet buffer pool
// ============================================================================

void testPacketPoolBasic() {
    std::cout << "[Test] Packet pool basic..." << std::endl;
    PacketBufferPool pool;

    AEGIS_ASSERT(pool.getFreeCount() == PacketBufferPool::PoolSize);

    int32_t idx1 = pool.acquireBlock();
    int32_t idx2 = pool.acquireBlock();

    AEGIS_ASSERT(idx1 != -1);
    AEGIS_ASSERT(idx2 != -1);
    AEGIS_ASSERT(idx1 != idx2);
    AEGIS_ASSERT(pool.getFreeCount() == PacketBufferPool::PoolSize - 2);

    uint8_t* ptr1 = pool.getBlockData(idx1);
    AEGIS_ASSERT(ptr1 != nullptr);
    ptr1[0] = 0xAA;
    ptr1[2047] = 0x55;

    pool.releaseBlock(idx1);
    AEGIS_ASSERT(pool.getFreeCount() == PacketBufferPool::PoolSize - 1);

    // FIFO free list: the released index goes to the tail.
    int32_t idx3 = pool.acquireBlock();
    AEGIS_ASSERT(idx3 == 2);
    AEGIS_ASSERT(pool.getBlockData(idx3) != nullptr);
    pool.releaseBlock(idx2);
    pool.releaseBlock(idx3);
    AEGIS_ASSERT(pool.getOutstandingCount() == 0);
}

void testPacketPoolMisuseDetection() {
    std::cout << "[Test] Packet pool double/invalid release detection..." << std::endl;
    PacketBufferPool pool;
    int32_t a = pool.acquireBlock();
    pool.releaseBlock(static_cast<uint32_t>(a));
    pool.releaseBlock(static_cast<uint32_t>(a)); // double release
    AEGIS_ASSERT_EQ(pool.getInvalidReleaseCount(), uint64_t{1});
    AEGIS_ASSERT(pool.getFreeCount() == PacketBufferPool::PoolSize); // no duplicate index

    pool.releaseBlock(PacketBufferPool::PoolSize + 5); // out of range
    AEGIS_ASSERT_EQ(pool.getInvalidReleaseCount(), uint64_t{2});

    // retain/release reference counting
    int32_t b = pool.acquireBlock();
    pool.retainBlock(static_cast<uint32_t>(b));
    pool.releaseBlock(static_cast<uint32_t>(b));
    AEGIS_ASSERT(pool.getOutstandingCount() == 1);
    pool.releaseBlock(static_cast<uint32_t>(b));
    AEGIS_ASSERT(pool.getOutstandingCount() == 0);
}

void testPacketPoolExhaustion() {
    std::cout << "[Test] Packet pool exhaustion..." << std::endl;
    PacketBufferPool pool;
    std::vector<int32_t> held;
    held.reserve(PacketBufferPool::PoolSize);
    for (size_t i = 0; i < PacketBufferPool::PoolSize; ++i) {
        int32_t b = pool.acquireBlock();
        AEGIS_ASSERT(b >= 0);
        held.push_back(b);
    }
    AEGIS_ASSERT(pool.acquireBlock() == -1);
    std::set<int32_t> unique(held.begin(), held.end());
    AEGIS_ASSERT(unique.size() == PacketBufferPool::PoolSize);
    for (int32_t b : held) pool.releaseBlock(static_cast<uint32_t>(b));
    AEGIS_ASSERT(pool.getFreeCount() == PacketBufferPool::PoolSize);
    AEGIS_ASSERT(pool.getInvalidReleaseCount() == 0);
}

void testPacketPoolCrossThread() {
    const uint64_t n = scaled(2000000, 100000);
    std::cout << "[Test] Packet pool acquire/release across threads (" << n << " cycles)..." << std::endl;
    // Mirrors the pipeline contract: one acquiring thread, one releasing thread.
    PacketBufferPool pool;
    LockFreeSPSCQueue<uint32_t, 4096> handoff;
    std::thread releaser([&] {
        uint32_t idx = 0;
        while (handoff.blockingPop(idx)) {
            AEGIS_ASSERT(pool.getBlockData(idx)[0] == static_cast<uint8_t>(idx));
            pool.releaseBlock(idx);
        }
    });
    for (uint64_t i = 0; i < n; ++i) {
        int32_t b;
        while ((b = pool.acquireBlock()) < 0) cpuRelax();
        pool.getBlockData(static_cast<uint32_t>(b))[0] = static_cast<uint8_t>(b);
        AEGIS_ASSERT(handoff.blockingPush(static_cast<uint32_t>(b)));
    }
    handoff.close();
    releaser.join();
    AEGIS_ASSERT(pool.getFreeCount() == PacketBufferPool::PoolSize);
    AEGIS_ASSERT(pool.getInvalidReleaseCount() == 0);
}

// ============================================================================
// Parser
// ============================================================================

void testPacketParserBasic() {
    std::cout << "[Test] Packet parser basic..." << std::endl;
    auto pkt = legacyMockPacket();

    PacketView view;
    bool success = PacketParser::parse(0, pkt.data(), pkt.size(), 1700000000, 123456, view);

    AEGIS_ASSERT(success);
    AEGIS_ASSERT(view.has_ip);
    AEGIS_ASSERT(view.has_tcp);
    AEGIS_ASSERT(!view.has_udp);
    AEGIS_ASSERT(view.eth.dest_mac[0] == 0x00 && view.eth.dest_mac[5] == 0x55);
    AEGIS_ASSERT(view.eth.src_mac[0] == 0x66 && view.eth.src_mac[5] == 0xBB);
    AEGIS_ASSERT(view.ip.src_ip == 0xC0A80101);
    AEGIS_ASSERT(view.ip.dest_ip == 0x0A000001);
    AEGIS_ASSERT(view.tcp.src_port == 1234);
    AEGIS_ASSERT(view.tcp.dest_port == 443);
    AEGIS_ASSERT(view.tcp.tcp_flags == 0x02);
    AEGIS_ASSERT(view.payload() == "Hello TLS!");
    AEGIS_ASSERT(view.payload_length == 10);
}

void testPacketParserMalformedAndProtocols() {
    std::cout << "[Test] Packet parser malformed frames and protocols..." << std::endl;
    PacketView v;
    std::vector<uint8_t> runt(10, 0);
    AEGIS_ASSERT(!PacketParser::parse(0, runt.data(), runt.size(), 0, 0, v));
    AEGIS_ASSERT(!PacketParser::parse(0, nullptr, 0, 0, 0, v));

    FrameSpec s;
    s.src_ip = 1; s.dst_ip = 2;
    auto bad_ver = buildFrame(s);
    bad_ver[14] = 0x65;
    AEGIS_ASSERT(!PacketParser::parse(0, bad_ver.data(), bad_ver.size(), 0, 0, v));

    auto bad_ihl = buildFrame(s);
    bad_ihl[14] = 0x44; // IHL 4 -> 16 bytes < 20
    AEGIS_ASSERT(!PacketParser::parse(0, bad_ihl.data(), bad_ihl.size(), 0, 0, v));

    auto bad_tcp = buildFrame(s);
    bad_tcp[46] = 0x20;
    AEGIS_ASSERT(!PacketParser::parse(0, bad_tcp.data(), bad_tcp.size(), 0, 0, v));

    auto trunc_tcp = buildFrame(s);
    trunc_tcp.resize(14 + 20 + 10);
    AEGIS_ASSERT(!PacketParser::parse(0, trunc_tcp.data(), trunc_tcp.size(), 0, 0, v));

    FrameSpec u;
    u.protocol = Proto::UDP; u.src_ip = 5; u.dst_ip = 6; u.src_port = 5353; u.dst_port = 53;
    u.payload = dnsQuery("example.com");
    auto udp = buildFrame(u);
    AEGIS_ASSERT(PacketParser::parse(0, udp.data(), udp.size(), 0, 0, v));
    AEGIS_ASSERT(v.has_udp && !v.has_tcp && v.udp.dest_port == 53);
    AEGIS_ASSERT(v.tuple.protocol == Proto::UDP && v.tuple.dst_port == 53);

    auto arp = arpFrame();
    AEGIS_ASSERT(PacketParser::parse(0, arp.data(), arp.size(), 0, 0, v));
    AEGIS_ASSERT(!v.has_ip);

    // Extractors on generated payloads
    auto hello = tlsClientHello("www.example.org");
    AEGIS_ASSERT(SNIExtractor::isTLSClientHello(hello.data(), hello.size()));
    AEGIS_ASSERT(SNIExtractor::extract(hello.data(), hello.size()) == "www.example.org");
    auto http = httpGet("host.example:8080");
    AEGIS_ASSERT(HTTPHostExtractor::extract(http.data(), http.size()) == "host.example");
    auto dns = dnsQuery("a.b.example");
    char name[128];
    size_t len = DNSExtractor::extractQuery(dns.data(), dns.size(), name, sizeof(name));
    AEGIS_ASSERT(std::string(name, len) == "a.b.example");
}

// ============================================================================
// Connection tracker
// ============================================================================

void testConnectionTrackerBasic() {
    std::cout << "[Test] Connection tracker basic..." << std::endl;
    ConnectionTracker tracker(0);

    AEGIS_ASSERT(tracker.getActiveCount() == 0);

    FiveTuple tuple = {0x01020304, 0x05060708, 80, 12345, 6};
    Connection* conn = tracker.getOrCreateConnection(tuple);
    AEGIS_ASSERT(conn != nullptr);
    AEGIS_ASSERT(tracker.getActiveCount() == 1);
    AEGIS_ASSERT(conn->tuple == tuple);
    AEGIS_ASSERT(conn->state == ConnectionState::NEW);

    tracker.classifyConnection(conn, AppType::HTTP, "google.com");
    AEGIS_ASSERT(conn->app_type == AppType::HTTP);
    AEGIS_ASSERT(conn->state == ConnectionState::CLASSIFIED);
    AEGIS_ASSERT(std::string_view(conn->sni) == "google.com");

    Connection* forward = tracker.getConnection(tuple);
    Connection* reverse = tracker.getConnection(tuple.reverse());
    AEGIS_ASSERT(forward == conn);
    AEGIS_ASSERT(reverse == conn);

    tracker.updateConnection(conn, 100, true);
    AEGIS_ASSERT(conn->packets_out == 1);
    AEGIS_ASSERT(conn->bytes_out == 100);

    std::this_thread::sleep_for(std::chrono::milliseconds(1));
    size_t removed = tracker.cleanupStale(std::chrono::seconds(0));
    AEGIS_ASSERT(removed == 1);
    AEGIS_ASSERT(tracker.getActiveCount() == 0);
    AEGIS_ASSERT(tracker.getConnection(tuple) == nullptr);
}

// ============================================================================
// Rules
// ============================================================================

// Regression (PR #1 review): v1.0 parsed ports and CIDR prefix lengths with
// std::stoi, which accepts surrounding whitespace and leading zeros; the stricter parser must
// keep accepting padded lines instead of silently dropping the rule, while
// still rejecting non-numeric content.
void testRulesWhitespacePaddedPortAndCidr() {
    std::cout << "[Test] Rules file: whitespace-padded port and CIDR lines..." << std::endl;
    const std::string path = tempPath("padded_rules.txt");
    {
        std::ofstream f(path, std::ios::binary);
        f << "[BLOCKED_PORTS]\r\n"
          << "  8080\r\n"          // leading spaces, CRLF
          << "443 \t\n"            // trailing space and tab
          << "\t22\n"
          << "99x\n"                // still rejected: not a number
          << "70000\n"              // still rejected: out of range
          << "   \n"                // blank after trimming: ignored
          << "[BLOCKED_IPS]\n"
          << "10.0.0.0/ 8\n"        // space after the slash
          << " 172.16.0.0/12 \n"    // padded on both sides
          << "192.168.0.0/1x\n"     // still rejected
          << "[BLOCKED_PORTS]\n"
          << "000053\n"             // zero-padded: std::stoi in v1.0 gave 53
          << "0000000000000000000080\n"
          << "0065536\n"            // still rejected: out of range
          << "[BLOCKED_IPS]\n"
          << "100.64.0.0/010\n"     // zero-padded prefix length = /10
          << "192.0.2.0/0033\n";    // still rejected: /33
    }
    RuleManager rm;
    AEGIS_ASSERT(rm.loadRules(path));
    AEGIS_ASSERT(rm.isPortBlocked(8080));
    AEGIS_ASSERT(rm.isPortBlocked(443));
    AEGIS_ASSERT(rm.isPortBlocked(22));
    AEGIS_ASSERT(!rm.isPortBlocked(99));
    AEGIS_ASSERT(!rm.isPortBlocked(70000 & 0xFFFF));
    AEGIS_ASSERT(rm.isPortBlocked(53));
    AEGIS_ASSERT(rm.isPortBlocked(80));
    AEGIS_ASSERT(!rm.isPortBlocked(0));
    AEGIS_ASSERT_EQ(rm.getStats().blocked_ports, size_t{5});
    AEGIS_ASSERT(rm.isIPBlocked(0x0A010203));   // 10.1.2.3
    AEGIS_ASSERT(rm.isIPBlocked(0xAC1F0001));   // 172.31.0.1
    AEGIS_ASSERT(!rm.isIPBlocked(0xC0A80001));  // 192.168.0.1: malformed rule dropped
    AEGIS_ASSERT(rm.isIPBlocked(0x64400001));   // 100.64.0.1 via /010
    AEGIS_ASSERT(!rm.isIPBlocked(0x64800001));  // 100.128.0.1 outside /10
    AEGIS_ASSERT(!rm.isIPBlocked(0xC0000201));  // 192.0.2.1: /0033 rejected
    AEGIS_ASSERT_EQ(rm.getStats().blocked_ips, size_t{3});
    removeArtifacts({path});
}

void testRuleManagerRCUAndCIDR() {
    std::cout << "[Test] RuleManager copy-on-write and CIDR..." << std::endl;
    RuleManager rm;
    rm.blockSubnet("192.168.1.0/24");
    AEGIS_ASSERT(rm.isIPBlocked(0xC0A80105));
    AEGIS_ASSERT(!rm.isIPBlocked(0xC0A80205));

    std::atomic<bool> running{true};
    std::thread reader([&]() {
        RuleReader rr(&rm);
        while (running.load(std::memory_order_relaxed)) {
            auto reason = rm.shouldBlock(0xC0A80105, 80, AppType::HTTP, "example.com");
            AEGIS_ASSERT(reason.has_value());
            AEGIS_ASSERT(rr.check(0xC0A80105, 80, AppType::HTTP, "example.com").has_value());
        }
    });

    for (int i = 0; i < 50; ++i) {
        rm.blockIP(0x0A000000 + i);
        std::this_thread::sleep_for(std::chrono::microseconds(50));
    }

    running.store(false, std::memory_order_release);
    reader.join();

    AEGIS_ASSERT(rm.getStats().blocked_ips == 51); // 1 subnet + 50 IPs
}

void testRuleSemantics() {
    std::cout << "[Test] Rule matching semantics..." << std::endl;
    using T = RuleManager::BlockReason::Type;
    RuleManager rm;
    rm.blockDomain("*.Ads.Example");     // wildcard, case-insensitive
    rm.blockDomain("exact.example");      // exact, case-sensitive
    rm.blockDomain("foo*bar");            // not of the form *.x: never matches
    rm.blockPort(6666);
    rm.blockIP("10.9.8.7");
    rm.blockApp(AppType::DNS);

    AEGIS_ASSERT(rm.isDomainBlocked("x.ads.example"));
    AEGIS_ASSERT(rm.isDomainBlocked("deep.x.ADS.example"));
    AEGIS_ASSERT(rm.isDomainBlocked("ads.example"));       // apex matches
    AEGIS_ASSERT(!rm.isDomainBlocked("badads.example"));   // suffix must start at a label
    AEGIS_ASSERT(rm.isDomainBlocked("exact.example"));
    AEGIS_ASSERT(!rm.isDomainBlocked("EXACT.example"));    // exact rules are case-sensitive (v1.0 semantics)
    AEGIS_ASSERT(!rm.isDomainBlocked("sub.exact.example"));
    AEGIS_ASSERT(!rm.isDomainBlocked("fooxbar"));
    AEGIS_ASSERT(!rm.isDomainBlocked(""));

    AEGIS_ASSERT(rm.checkBlock(ipv4(10, 9, 8, 7), 1, AppType::HTTP, "") == T::IP);
    AEGIS_ASSERT(rm.checkBlock(1, 6666, AppType::HTTP, "") == T::PORT);
    AEGIS_ASSERT(rm.checkBlock(1, 53, AppType::DNS, "") == T::APP);
    AEGIS_ASSERT(rm.checkBlock(1, 443, AppType::HTTPS, "a.ads.example") == T::DOMAIN_NAME);
    AEGIS_ASSERT(!rm.checkBlock(1, 443, AppType::HTTPS, "fine.example").has_value());

    // Priority order is IP, PORT, APP, DOMAIN.
    AEGIS_ASSERT(rm.checkBlock(ipv4(10, 9, 8, 7), 6666, AppType::DNS, "a.ads.example") == T::IP);

    auto r = rm.shouldBlock(ipv4(10, 9, 8, 7), 1, AppType::HTTP, "");
    AEGIS_ASSERT(r && r->detail == "10.9.8.7");
    r = rm.shouldBlock(1, 443, AppType::HTTPS, "a.ads.example");
    AEGIS_ASSERT(r && r->detail == "a.ads.example");

    // RuleReader observes updates through the version counter.
    RuleReader rr(&rm);
    AEGIS_ASSERT(!rr.check(1, 443, AppType::HTTPS, "new.example").has_value());
    const uint64_t v0 = rm.version();
    rm.blockDomain("new.example");
    AEGIS_ASSERT(rm.version() > v0);
    AEGIS_ASSERT(rr.check(1, 443, AppType::HTTPS, "new.example") == T::DOMAIN_NAME);
    rm.unblockDomain("new.example");
    rm.unblockDomain("*.Ads.Example");
    AEGIS_ASSERT(!rr.check(1, 443, AppType::HTTPS, "new.example").has_value());
    AEGIS_ASSERT(!rr.check(1, 443, AppType::HTTPS, "a.ads.example").has_value());

    // CIDR edge cases
    RuleManager c;
    c.blockSubnet("0.0.0.0/0");
    AEGIS_ASSERT(c.isIPBlocked(0xDEADBEEF));
    RuleManager d;
    d.blockSubnet("172.16.0.0/12");
    AEGIS_ASSERT(d.isIPBlocked(ipv4(172, 31, 255, 255)));
    AEGIS_ASSERT(!d.isIPBlocked(ipv4(172, 32, 0, 0)));
    d.blockSubnet("1.2.3.4/33"); // rejected
    d.blockSubnet("1.2.3.4/x");  // rejected
    AEGIS_ASSERT(d.getStats().blocked_ips == 1);

    // Persistence round trip (including CRLF files and a malformed port).
    const std::string path = tempPath("rules_roundtrip.txt");
    AEGIS_ASSERT(rm.saveRules(path));
    RuleManager loaded;
    AEGIS_ASSERT(loaded.loadRules(path));
    AEGIS_ASSERT(loaded.isDomainBlocked("exact.example"));
    AEGIS_ASSERT(loaded.isPortBlocked(6666));
    AEGIS_ASSERT(loaded.isIPBlocked(ipv4(10, 9, 8, 7)));
    AEGIS_ASSERT(loaded.isAppBlocked(AppType::DNS));
    {
        std::ofstream f(path, std::ios::binary | std::ios::trunc);
        f << "[BLOCKED_APPS]\r\nHTTPS\r\n[BLOCKED_PORTS]\r\nnot-a-port\r\n8080\r\n";
    }
    RuleManager crlf;
    AEGIS_ASSERT(crlf.loadRules(path));
    AEGIS_ASSERT(crlf.isAppBlocked(AppType::HTTPS));
    AEGIS_ASSERT(crlf.isPortBlocked(8080));
    AEGIS_ASSERT(crlf.getStats().blocked_ports == 1);
    removeArtifacts({path});
}

// ============================================================================
// Dispatch topology
// ============================================================================

void testDispatchSymmetryAndSpread() {
    std::cout << "[Test] Flow dispatch symmetry and spread..." << std::endl;
    SplitMix64 rng(3);
    for (int i = 0; i < 20000; ++i) {
        FiveTuple t{static_cast<uint32_t>(rng.next()), static_cast<uint32_t>(rng.next()),
                    static_cast<uint16_t>(rng.next()), static_cast<uint16_t>(rng.next()),
                    static_cast<uint8_t>(i % 2 ? 6 : 17)};
        AEGIS_ASSERT(flowHash(t) == flowHash(t.reverse()));
    }

    // 2 LBs x 2 workers: with the v1.0 hash (same hash % 2 at both levels)
    // only workers {0, 3} received traffic. Every worker must now get a share.
    const int L = 2, W = 2;
    std::vector<std::unique_ptr<PacketQueue>> qs;
    std::vector<PacketQueue*> raw;
    for (int i = 0; i < L * W; ++i) {
        qs.push_back(std::make_unique<PacketQueue>());
        raw.push_back(qs.back().get());
    }
    LBManager lbm(L, W, raw);
    std::vector<int> hits(L * W, 0);
    const int n = 40000;
    for (int i = 0; i < n; ++i) {
        FiveTuple t{static_cast<uint32_t>(rng.next()), static_cast<uint32_t>(rng.next()),
                    static_cast<uint16_t>(rng.next()), static_cast<uint16_t>(rng.next()), 6};
        LoadBalancer& lb = lbm.getLBForPacket(t);
        AEGIS_ASSERT(&lb == &lbm.getLBForPacket(t.reverse()));
        const int w = lb.selectWorker(t);
        AEGIS_ASSERT(w == lb.selectWorker(t.reverse()));
        hits[lb.getId() * W + w]++;
    }
    for (int h : hits) {
        AEGIS_ASSERT(h > n / (L * W) * 8 / 10); // within 20% of uniform
    }

    bool threw = false;
    try {
        LBManager bad(2, 2, std::vector<PacketQueue*>(3, raw[0]));
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    AEGIS_ASSERT(threw);
}

// ============================================================================
// Worker / LB lifecycle (standalone, no engine)
// ============================================================================

void testPipelineBasic() {
    std::cout << "[Test] LB -> worker -> output integration..." << std::endl;

    RuleManager rule_manager;
    LockFreeSPSCQueue<PacketView, 8192> out_queue_0;
    std::vector<LockFreeSPSCQueue<PacketView, 8192>*> output_queues = {&out_queue_0};

    WorkerManager wm(1, &rule_manager, output_queues);
    auto worker_queues = wm.getQueuePtrs();
    LBManager lbm(1, 1, worker_queues);

    wm.startAll();
    lbm.startAll();

    auto pkt = legacyMockPacket();
    PacketView view;
    AEGIS_ASSERT(PacketParser::parse(0, pkt.data(), pkt.size(), 1700000000, 123456, view));

    LoadBalancer& lb = lbm.getLB(0);
    AEGIS_ASSERT(lb.getInputQueue().push(view));

    // Ordered graceful shutdown: upstream first. The packet must come out
    // even though stop was requested immediately after the push.
    lbm.stopAll();
    wm.stopAll();

    PacketView out_view;
    AEGIS_ASSERT(out_queue_0.blockingPop(out_view));
    AEGIS_ASSERT(out_view.has_ip);
    AEGIS_ASSERT(out_view.has_tcp);
    AEGIS_ASSERT(out_view.action == PacketAction::FORWARD);
    AEGIS_ASSERT(out_view.payload() == "Hello TLS!");
    AEGIS_ASSERT(!out_queue_0.blockingPop(out_view)); // worker closed its output
}

void testStageDrainsQueuedInputOnStop() {
    std::cout << "[Test] LB/worker drain queued input on stop..." << std::endl;
    const int W = 3;
    RuleManager rm;
    std::vector<std::unique_ptr<PacketQueue>> outs;
    std::vector<PacketQueue*> raw_outs;
    for (int i = 0; i < W; ++i) {
        outs.push_back(std::make_unique<PacketQueue>());
        raw_outs.push_back(outs.back().get());
    }
    WorkerManager wm(W, &rm, raw_outs);
    LBManager lbm(1, W, wm.getQueuePtrs());

    // Queue input before any thread exists.
    auto frame = legacyMockPacket();
    const int n = 5000;
    PacketView v;
    for (int i = 0; i < n; ++i) {
        AEGIS_ASSERT(PacketParser::parse(static_cast<uint32_t>(i), frame.data(), frame.size(),
                                         static_cast<uint32_t>(i), 0, v));
        // Vary the source port so packets spread across workers.
        v.tuple.src_port = static_cast<uint16_t>(i);
        AEGIS_ASSERT(lbm.getLB(0).getInputQueue().push(v));
    }

    wm.startAll();
    lbm.startAll();
    lbm.stopAll(); // close immediately: must still forward all 5000
    wm.stopAll();

    std::set<uint32_t> seen;
    for (auto* q : raw_outs) {
        while (q->blockingPop(v)) {
            AEGIS_ASSERT(seen.insert(v.block_idx).second); // no duplicates
        }
        AEGIS_ASSERT(q->drained());
    }
    AEGIS_ASSERT_EQ(seen.size(), static_cast<size_t>(n));
    const auto st = lbm.getLB(0).getStats();
    AEGIS_ASSERT_EQ(st.packets_dispatched, static_cast<uint64_t>(n));
    AEGIS_ASSERT_EQ(st.packets_rejected, uint64_t{0});
    for (uint64_t c : st.per_worker_packets) AEGIS_ASSERT(c > 0);
}

void testWorkerDoesNotAbandonWhenOutputFull() {
    std::cout << "[Test] Worker keeps waiting for output space during stop..." << std::endl;
    RuleManager rm;
    PacketQueue out;
    PacketWorker worker(0, &rm, &out);

    auto frame = legacyMockPacket();
    PacketView v;
    AEGIS_ASSERT(PacketParser::parse(0, frame.data(), frame.size(), 0, 0, v));
    // Pre-fill output (roles transfer to the worker via thread start).
    const int prefill = 4000, input = 8000;
    for (int i = 0; i < prefill; ++i) { v.block_idx = static_cast<uint32_t>(i); AEGIS_ASSERT(out.push(v)); }
    for (int i = 0; i < input; ++i) { v.block_idx = static_cast<uint32_t>(prefill + i); AEGIS_ASSERT(worker.getInputQueue().push(v)); }

    worker.start();
    worker.start(); // second start is a no-op
    std::thread stopper([&] { worker.stop(); }); // blocks until the worker finished
    std::this_thread::sleep_for(std::chrono::milliseconds(30));

    uint32_t expected = 0;
    while (out.blockingPop(v)) {
        AEGIS_ASSERT_EQ(v.block_idx, expected); // single flow: FIFO order preserved
        ++expected;
    }
    stopper.join();
    worker.stop(); // idempotent
    AEGIS_ASSERT_EQ(expected, static_cast<uint32_t>(prefill + input));
    AEGIS_ASSERT_EQ(worker.getStats().packets_processed, static_cast<uint64_t>(input));
    AEGIS_ASSERT_EQ(worker.getStats().output_rejected, uint64_t{0});
}

// ============================================================================
// Hot-path allocation checks
// ============================================================================

void testHotPathAllocationFree() {
    std::cout << "[Test] Worker hot path performs no heap allocation..." << std::endl;
    if (!AllocCounter::available()) {
        std::cout << "  (allocation counter not compiled in this configuration: "
                     "sanitizer build or AEGIS_ALLOC_COUNTER=OFF; check not executed)" << std::endl;
        return;
    }

    RuleManager rm;
    installCorpusRules(rm);
    rm.blockDomain("*.another-pattern.example");
    rm.blockDomain("zzz-exact.example");
    PacketQueue out;
    PacketWorker worker(0, &rm, &out); // not started: processPacket called directly

    // Long names (> small-string-optimisation capacity) so that any temporary
    // std::string would have to allocate.
    const std::string long_allowed = "a-rather-long-hostname-for-testing.allowed.example";
    const std::string long_blocked = "a-rather-long-hostname-for-testing.blocked.example";
    std::vector<std::vector<uint8_t>> frames;
    auto tcp = [&](uint32_t c, uint16_t cp, uint16_t sp, uint8_t flags, std::vector<uint8_t> payload) {
        FrameSpec s; s.src_ip = c; s.dst_ip = ipv4(93, 184, 0, 1); s.src_port = cp; s.dst_port = sp;
        s.tcp_flags = flags; s.payload = std::move(payload);
        frames.push_back(buildFrame(s));
    };
    for (uint16_t i = 0; i < 16; ++i) {
        tcp(ipv4(10, 1, 0, static_cast<uint8_t>(i)), static_cast<uint16_t>(30000 + i), 443, Flags::PSH | Flags::ACK,
            tlsClientHello(i % 2 ? long_allowed : long_blocked));
        tcp(ipv4(10, 2, 0, static_cast<uint8_t>(i)), static_cast<uint16_t>(31000 + i), 80, Flags::PSH | Flags::ACK,
            httpGet(i % 2 ? long_allowed : long_blocked));
        tcp(ipv4(10, 66, 0, static_cast<uint8_t>(i)), static_cast<uint16_t>(32000 + i), 443, Flags::SYN, {});
        tcp(ipv4(10, 3, 0, static_cast<uint8_t>(i)), static_cast<uint16_t>(33000 + i), 8080, Flags::ACK, opaqueData(100));
        FrameSpec u; u.protocol = Proto::UDP; u.src_ip = ipv4(10, 4, 0, static_cast<uint8_t>(i));
        u.dst_ip = ipv4(8, 8, 8, 8); u.src_port = static_cast<uint16_t>(34000 + i); u.dst_port = 53;
        u.payload = dnsQuery(i % 2 ? long_allowed : long_blocked);
        frames.push_back(buildFrame(u));
    }
    std::vector<PacketView> views(frames.size());
    for (size_t i = 0; i < frames.size(); ++i) {
        AEGIS_ASSERT(PacketParser::parse(static_cast<uint32_t>(i), frames[i].data(), frames[i].size(), 0, 0, views[i]));
    }

    // Warm-up: creates connections and takes the first rule snapshot.
    for (auto& v : views) (void)PacketWorkerTestAccess::process(worker, v);

    size_t drops = 0;
    AllocScope scope;
    for (int rep = 0; rep < 200; ++rep) {
        for (auto& v : views) {
            PacketView copy = v;
            drops += PacketWorkerTestAccess::process(worker, copy) == PacketAction::DROP;
            copy.action = PacketAction::FORWARD;
            AEGIS_ASSERT(out.tryPush(copy));
            PacketView sink;
            AEGIS_ASSERT(out.tryPop(sink));
        }
    }
    // Rule lookups through both allocation-free entry points.
    RuleReader rr(&rm);
    (void)rr.check(1, 1, AppType::UNKNOWN, long_allowed); // first call refreshes snapshot (no alloc)
    for (int i = 0; i < 1000; ++i) {
        (void)rr.check(ipv4(10, 66, 1, 1), 443, AppType::HTTPS, long_allowed);
        (void)rr.check(1, 443, AppType::HTTPS, long_blocked);
        (void)rm.checkBlock(1, 443, AppType::HTTPS, long_allowed);
        (void)rm.isDomainBlocked(long_allowed);
    }
    const uint64_t allocs = scope.finish();
    std::cout << "  steady-state allocations over " << 200 * views.size() << " packets + 4000 lookups: "
              << allocs << std::endl;
    AEGIS_ASSERT_EQ(allocs, uint64_t{0});
    AEGIS_ASSERT(drops > 0);

    // A rule update forces one snapshot refresh per reader; still no allocation
    // on the reader side (the writer side allocates the new table).
    rm.blockDomain("late-addition.example");
    AllocScope scope2;
    for (auto& v : views) { PacketView c = v; (void)PacketWorkerTestAccess::process(worker, c); }
    AEGIS_ASSERT_EQ(scope2.finish(), uint64_t{0});

    // Sanity: the counter observes allocations made both by our code (the
    // new-expression) and inside the C++ runtime (the string's heap buffer).
    // If the runtime's allocations were invisible (e.g. a shared C++ runtime
    // DLL on Windows), the zero-allocation result above would be meaningless.
    static std::string* volatile escape = nullptr;
    AllocScope scope3;
    escape = new std::string(long_allowed);
    const uint64_t sanity = scope3.finish();
    std::cout << "  counter sanity check (new std::string of " << long_allowed.size() << " chars): "
              << sanity << " allocations" << std::endl;
    AEGIS_ASSERT(sanity >= 2);
    delete escape;
}

// ============================================================================
// Engine end-to-end
// ============================================================================

struct EngineRunResult {
    bool ok = false;
    DPIEngine::PipelineStats stats{};
    std::vector<PcapRecord> output;
};

static EngineRunResult runEngine(const std::string& in, const std::string& out, int lbs, int wpl,
                                 bool with_rules, int stop_after_ms = -1) {
    EngineRunResult r;
    DPIEngine::Config cfg;
    cfg.num_load_balancers = lbs;
    cfg.workers_per_lb = wpl;
    DPIEngine engine(cfg);
    AEGIS_ASSERT(engine.initialize());
    Watchdog::EngineScope watch(engine);
    if (with_rules) installCorpusRules(engine.getRuleManager());

    std::thread stopper;
    if (stop_after_ms >= 0) {
        stopper = std::thread([&engine, stop_after_ms] {
            std::this_thread::sleep_for(std::chrono::milliseconds(stop_after_ms));
            engine.stop(); // concurrent with processFile()
        });
    }
    r.ok = engine.processFile(in, out);
    if (stopper.joinable()) stopper.join();
    engine.stop(); // idempotent
    r.stats = engine.getPipelineStats();
    readPcap(out, r.output);
    return r;
}

// Verifies the run against the corpus oracle. When `complete` is false (run
// stopped early) the reader processed a prefix of the file; the oracle is
// applied to that prefix.
static void verifyRun(const std::vector<CorpusPacket>& corpus, const EngineRunResult& r, bool complete) {
    const auto& s = r.stats;
    AEGIS_ASSERT_EQ(s.buffers_outstanding, uint64_t{0});
    AEGIS_ASSERT_EQ(s.invalid_releases, uint64_t{0});
    AEGIS_ASSERT_EQ(s.residual_packets, uint64_t{0});
    AEGIS_ASSERT_EQ(s.reader_rejected, uint64_t{0});
    AEGIS_ASSERT_EQ(s.stage_rejected, uint64_t{0});
    AEGIS_ASSERT_EQ(s.write_errors, uint64_t{0});
    AEGIS_ASSERT_EQ(s.packets_read, s.parse_errors + s.packets_processed);
    AEGIS_ASSERT_EQ(s.packets_processed, s.packets_forwarded + s.packets_dropped);
    AEGIS_ASSERT(s.packets_read <= corpus.size());
    if (complete) {
        AEGIS_ASSERT(r.ok);
        AEGIS_ASSERT_EQ(s.packets_read, static_cast<uint64_t>(corpus.size()));
    }

    uint64_t exp_fwd = 0, exp_drop = 0, exp_bad = 0;
    std::set<uint32_t> expected_out;
    for (uint64_t i = 0; i < s.packets_read; ++i) {
        const auto& c = corpus[i];
        if (!c.parse_ok) { ++exp_bad; continue; }
        if (c.expect_drop) { ++exp_drop; continue; }
        ++exp_fwd;
        expected_out.insert(c.record.ts_sec);
    }
    AEGIS_ASSERT_EQ(s.parse_errors, exp_bad);
    AEGIS_ASSERT_EQ(s.packets_dropped, exp_drop);
    AEGIS_ASSERT_EQ(s.packets_forwarded, exp_fwd);
    AEGIS_ASSERT_EQ(static_cast<uint64_t>(r.output.size()), exp_fwd);

    std::set<uint32_t> seen;
    std::unordered_map<uint32_t, uint32_t> last_in_flow;
    for (const auto& rec : r.output) {
        AEGIS_ASSERT(seen.insert(rec.ts_sec).second);           // no duplicates
        AEGIS_ASSERT(expected_out.count(rec.ts_sec) == 1);      // only expected packets
        const auto& src = corpus[rec.ts_sec - 1].record;
        AEGIS_ASSERT(rec.data == src.data);                     // byte-identical
        AEGIS_ASSERT(rec.ts_usec == src.ts_usec);
        const uint32_t flow = rec.ts_usec;
        if (flow != 0) {
            auto it = last_in_flow.find(flow);
            if (it != last_in_flow.end()) AEGIS_ASSERT(it->second < rec.ts_sec); // per-flow order
            last_in_flow[flow] = rec.ts_sec;
        }
    }
}

void testDPIEngineEndToEnd() {
    std::cout << "[Test] Engine end-to-end on samples/sample_capture.pcap..." << std::endl;

    DPIEngine::Config config;
    config.num_load_balancers = 1;
    config.workers_per_lb = 2;
    config.verbose = false;

    DPIEngine engine(config);
    AEGIS_ASSERT(engine.initialize());
    Watchdog::EngineScope watch(engine);
    engine.blockDomain("blocked.com");

    const std::string out = tempPath("sample_out.pcap");
    bool success = engine.processFile("samples/sample_capture.pcap", out);
    AEGIS_ASSERT(success);

    std::cout << engine.generateReport() << std::endl;

    const auto s = engine.getPipelineStats();
    AEGIS_ASSERT(engine.getStats().total_processed > 0);
    AEGIS_ASSERT_EQ(s.packets_read, s.parse_errors + s.packets_processed);
    AEGIS_ASSERT_EQ(s.buffers_outstanding, uint64_t{0});

    std::vector<PcapRecord> in_recs, out_recs;
    AEGIS_ASSERT(readPcap("samples/sample_capture.pcap", in_recs));
    AEGIS_ASSERT(readPcap(out, out_recs));
    AEGIS_ASSERT_EQ(s.packets_read, static_cast<uint64_t>(in_recs.size()));
    AEGIS_ASSERT_EQ(static_cast<uint64_t>(out_recs.size()), s.packets_forwarded);

    // Second use of a finished engine is refused (single-use lifecycle).
    AEGIS_ASSERT(!engine.processFile("samples/sample_capture.pcap", out));
    removeArtifacts({out});
}

void testEngineCorpusTopologies() {
    std::cout << "[Test] Engine corpus: forwarded/dropped/malformed across topologies..." << std::endl;
    CorpusOptions opt;
    opt.num_flows = scaled(600, 150);
    auto corpus = generateCorpus(opt);
    const std::string in = tempPath("corpus_mixed.pcap");
    AEGIS_ASSERT(writePcap(in, corpusRecords(corpus)));

    const int topologies[][2] = {{1, 1}, {1, 2}, {2, 2}, {3, 1}, {1, 4}, {2, 3}};
    for (const auto& t : topologies) {
        auto r = runEngine(in, tempPath("corpus_mixed_out.pcap"), t[0], t[1], true);
        std::cout << "  " << t[0] << " LB x " << t[1] << " workers: read=" << r.stats.packets_read
                  << " fwd=" << r.stats.packets_forwarded << " drop=" << r.stats.packets_dropped
                  << " parse_err=" << r.stats.parse_errors << std::endl;
        verifyRun(corpus, r, true);
        AEGIS_ASSERT(r.stats.packets_dropped > 0);
        AEGIS_ASSERT(r.stats.parse_errors > 0);
    }

    // No rules: everything that parses is forwarded.
    auto r = runEngine(in, tempPath("corpus_norules_out.pcap"), 1, 2, false);
    AEGIS_ASSERT(r.ok);
    AEGIS_ASSERT_EQ(r.stats.packets_dropped, uint64_t{0});
    AEGIS_ASSERT_EQ(r.stats.packets_forwarded, r.stats.packets_processed);
    removeArtifacts({in, tempPath("corpus_mixed_out.pcap"), tempPath("corpus_norules_out.pcap")});
}

void testEngineBackpressureLargeCorpus() {
    CorpusOptions opt;
    opt.num_flows = scaled(3000, 1500);
    opt.data_packets_per_flow = 10;
    auto corpus = generateCorpus(opt);
    std::cout << "[Test] Engine backpressure with " << corpus.size()
              << " packets (> queue capacity 8192)..." << std::endl;
    const std::string in = tempPath("corpus_large.pcap");
    AEGIS_ASSERT(writePcap(in, corpusRecords(corpus)));
    auto r = runEngine(in, tempPath("corpus_large_out.pcap"), 1, 1, true);
    verifyRun(corpus, r, true);
    removeArtifacts({in, tempPath("corpus_large_out.pcap")});
}

void testEngineInputErrors() {
    std::cout << "[Test] Engine missing/corrupt/truncated/oversized input..." << std::endl;
    const std::string out = tempPath("err_out.pcap");
    {
        DPIEngine e(DPIEngine::Config{});
        AEGIS_ASSERT(e.initialize());
        AEGIS_ASSERT(!e.processFile(tempPath("does_not_exist.pcap"), out));
        AEGIS_ASSERT(e.getPipelineStats().buffers_outstanding == 0);
    }
    {
        const std::string bad = tempPath("bad_magic.pcap");
        AEGIS_ASSERT(writePcap(bad, {}, 0x12345678));
        DPIEngine e(DPIEngine::Config{});
        AEGIS_ASSERT(e.initialize());
        AEGIS_ASSERT(!e.processFile(bad, out));
    }
    {
        // Header shorter than 24 bytes
        const std::string tiny = tempPath("tiny.pcap");
        { std::ofstream f(tiny, std::ios::binary); f << "abc"; }
        DPIEngine e(DPIEngine::Config{});
        AEGIS_ASSERT(e.initialize());
        AEGIS_ASSERT(!e.processFile(tiny, out));
    }
    CorpusOptions opt;
    opt.num_flows = 40;
    auto corpus = generateCorpus(opt);
    {
        // Truncated last record: earlier packets are processed, run reports failure.
        const std::string trunc = tempPath("truncated.pcap");
        AEGIS_ASSERT(writePcap(trunc, corpusRecords(corpus)));
        const auto size = std::filesystem::file_size(trunc);
        std::filesystem::resize_file(trunc, size - 5);
        auto r = runEngine(trunc, out, 1, 2, true);
        AEGIS_ASSERT(!r.ok);
        AEGIS_ASSERT(r.stats.reader_status == PcapReader::ReadStatus::TRUNCATED);
        AEGIS_ASSERT_EQ(r.stats.packets_read, static_cast<uint64_t>(corpus.size() - 1));
        verifyRun(corpus, r, false);
    }
    {
        // Oversized record (> 2048-byte block)
        auto recs = corpusRecords(corpus);
        recs.resize(10);
        PcapRecord big;
        big.ts_sec = 999999;
        big.data.assign(4000, 0x42);
        recs.push_back(big);
        const std::string over = tempPath("oversized.pcap");
        AEGIS_ASSERT(writePcap(over, recs));
        auto r = runEngine(over, out, 1, 1, true);
        AEGIS_ASSERT(!r.ok);
        AEGIS_ASSERT(r.stats.reader_status == PcapReader::ReadStatus::OVERSIZED);
        AEGIS_ASSERT_EQ(r.stats.packets_read, uint64_t{10});
        AEGIS_ASSERT_EQ(r.stats.buffers_outstanding, uint64_t{0});
    }
    {
        // Unwritable output path
        DPIEngine e(DPIEngine::Config{});
        AEGIS_ASSERT(e.initialize());
        AEGIS_ASSERT(!e.processFile("samples/sample_capture.pcap",
                                    tempPath("no_such_dir/sub/out.pcap")));
    }
    {
        DPIEngine::Config bad;
        bad.workers_per_lb = 0;
        DPIEngine e(bad);
        AEGIS_ASSERT(!e.initialize());
    } // destructor of a never-initialised engine must be safe
    removeArtifacts({out, tempPath("bad_magic.pcap"), tempPath("tiny.pcap"), tempPath("truncated.pcap"),
                     tempPath("oversized.pcap")});
}

// Regression (PR #1 review): a failed initialize() (missing rules file) must
// leave the engine retryable; before the fix the retry appended a second set
// of writer queues and WorkerManager threw std::invalid_argument.
void testEngineInitializeRetryAfterRulesFailure() {
    std::cout << "[Test] Engine initialize() retry after rules-file failure..." << std::endl;
    const std::string rules = tempPath("retry_rules.txt");
    std::filesystem::remove(rules);
    DPIEngine::Config cfg;
    cfg.num_load_balancers = 2;
    cfg.workers_per_lb = 2;
    cfg.rules_file = rules;
    DPIEngine e(cfg);
    AEGIS_ASSERT(!e.initialize());           // rules file missing
    AEGIS_ASSERT(!e.initialize());           // retry with the file still missing
    { std::ofstream f(rules); f << "[BLOCKED_DOMAINS]\n*.blocked.example\n"; }
    AEGIS_ASSERT(e.initialize());            // fixed file: must now succeed
    AEGIS_ASSERT_EQ(e.getRuleManager().getStats().blocked_domains, size_t{1});

    CorpusOptions opt;
    opt.num_flows = 60;
    auto corpus = generateCorpus(opt);
    const std::string in = tempPath("retry_in.pcap"), out = tempPath("retry_out.pcap");
    AEGIS_ASSERT(writePcap(in, corpusRecords(corpus)));
    AEGIS_ASSERT(e.processFile(in, out));
    const auto s = e.getPipelineStats();
    AEGIS_ASSERT_EQ(s.packets_read, static_cast<uint64_t>(corpus.size()));
    AEGIS_ASSERT_EQ(s.buffers_outstanding, uint64_t{0});
    removeArtifacts({rules, in, out});
}

// Regression (PR #1 review): a stream I/O error at a record boundary (zero
// bytes read, badbit set) was reported as END_OF_FILE, which processFile()
// treats as a complete, successful read. std::istream::read sets badbit when
// its streambuf throws, exactly as for a device read error; the streambuf
// below throws after a given number of bytes.
namespace {
class FailingStreambuf : public std::streambuf {
public:
    FailingStreambuf(std::string data, size_t fail_at) : data_(std::move(data)), fail_at_(fail_at) {}
protected:
    int_type underflow() override {
        if (pos_ >= fail_at_) throw std::runtime_error("simulated device read error");
        if (pos_ >= data_.size()) return traits_type::eof();
        return traits_type::to_int_type(data_[pos_]);
    }
    int_type uflow() override {
        const int_type c = underflow();
        if (!traits_type::eq_int_type(c, traits_type::eof())) ++pos_;
        return c;
    }
private:
    std::string data_;
    size_t fail_at_;
    size_t pos_ = 0;
};
} // namespace

void testPcapReadFailureClassification() {
    std::cout << "[Test] PCAP read-failure classification (EOF vs truncation vs I/O error)..." << std::endl;
    using RS = PcapReader::ReadStatus;
    char buf[16];
    {   // Clean end at a record boundary.
        std::istringstream s(std::string{});
        s.read(buf, sizeof buf);
        AEGIS_ASSERT(!s.good() && s.gcount() == 0);
        AEGIS_ASSERT(PcapReader::classifyFailedRead(s, true) == RS::END_OF_FILE);
        AEGIS_ASSERT(PcapReader::classifyFailedRead(s, false) == RS::TRUNCATED); // body expected
    }
    {   // Partial record.
        std::istringstream s(std::string("abc"));
        s.read(buf, sizeof buf);
        AEGIS_ASSERT(s.gcount() == 3);
        AEGIS_ASSERT(PcapReader::classifyFailedRead(s, true) == RS::TRUNCATED);
    }
    {   // Device error before any byte of the next record: the reported bug.
        FailingStreambuf sb(std::string(64, 'x'), 0);
        std::istream s(&sb);
        s.read(buf, sizeof buf);
        AEGIS_ASSERT(s.bad() && !s.good() && s.gcount() == 0); // the old code called this EOF
        AEGIS_ASSERT(PcapReader::classifyFailedRead(s, true) == RS::IO_ERROR);
    }
    {   // Device error in the middle of a record.
        FailingStreambuf sb(std::string(64, 'x'), 5);
        std::istream s(&sb);
        s.read(buf, sizeof buf);
        // gcount() after a throwing streambuf is implementation-specific
        // (libstdc++ leaves it 0), so on libstdc++ a mid-record error also
        // looked like a clean EOF to the old zero-byte rule.
        AEGIS_ASSERT(s.bad());
        AEGIS_ASSERT(PcapReader::classifyFailedRead(s, true) == RS::IO_ERROR);
        AEGIS_ASSERT(PcapReader::classifyFailedRead(s, false) == RS::IO_ERROR);
    }
}

// Regression (PR #1 review): if creating a pipeline thread throws part-way
// through start-up, stages that never started never close their downstream
// queues; the engine's destructor then blocked forever joining the stages
// that did start. Thread creation is made to fail by injecting std::bad_alloc
// into the n-th allocation of the test thread (std::thread allocates its
// state), for every n until processFile() completes normally.
void testEnginePartialStartupFailureCleanup() {
    if (!AllocCounter::available()) {
        std::cout << "[Test] Engine partial start-up failure: skipped (operator new not replaced in this build)"
                  << std::endl;
        return;
    }
    std::cout << "[Test] Engine cleanup after thread-creation failure at every start-up step..." << std::endl;
    CorpusOptions opt;
    opt.num_flows = 40;
    auto corpus = generateCorpus(opt);
    const std::string in = tempPath("startup_fail_in.pcap"), out = tempPath("startup_fail_out.pcap");
    AEGIS_ASSERT(writePcap(in, corpusRecords(corpus)));
    DPIEngine::Config cfg;
    cfg.num_load_balancers = 2;
    cfg.workers_per_lb = 2;  // 1 writer + 4 workers + 2 LBs + reader
    int injected_failures = 0;
    bool completed = false;
    for (uint64_t n = 1; n <= 500 && !completed; ++n) {
        auto engine = std::make_unique<DPIEngine>(cfg);
        AEGIS_ASSERT(engine->initialize());
        bool threw = false, ok = false;
        AllocCounter::failNthAllocation(n);
        try {
            ok = engine->processFile(in, out);
        } catch (const std::bad_alloc&) {
            threw = true;
        }
        AllocCounter::failNthAllocation(0);
        if (threw) {
            const auto s = engine->getPipelineStats();
            AEGIS_ASSERT_EQ(s.buffers_outstanding, uint64_t{0});
            AEGIS_ASSERT_EQ(s.packets_read, uint64_t{0});
            ++injected_failures;
        } else {
            AEGIS_ASSERT(ok);   // failure point beyond processFile's allocations
            completed = true;
        }
        // Destroy with a deadline: before the fix this blocked forever.
        std::atomic<bool> destroyed{false};
        std::thread destroyer([&] { engine.reset(); destroyed.store(true); });
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(60);
        while (!destroyed.load() && std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        if (!destroyed.load()) {
            std::cerr << "Engine destruction hung after an injected failure at allocation #" << n << std::endl;
            std::abort();
        }
        destroyer.join();
    }
    AEGIS_ASSERT(completed);
    AEGIS_ASSERT(injected_failures > 0);
    std::cout << "  injected start-up failures: " << injected_failures << ", all cleaned up" << std::endl;
    removeArtifacts({in, out});
}

// Regression (PR #1 review): processFile() validates the input before it
// truncates the output, so with input == output the reader could validate the
// header, the output open then truncated the capture, and the run could
// report success with a partial file. The same file must be rejected,
// whatever path spelling refers to it, and left untouched.
void testEngineRejectsSameInputAndOutput() {
    std::cout << "[Test] Engine rejects input and output that are the same file..." << std::endl;
    CorpusOptions opt;
    opt.num_flows = 400;   // larger than one stream buffer
    auto corpus = generateCorpus(opt);
    const std::string in = tempPath("same_file.pcap");
    AEGIS_ASSERT(writePcap(in, corpusRecords(corpus)));
    auto readAll = [](const std::string& p) {
        std::ifstream f(p, std::ios::binary);
        return std::string(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
    };
    const std::string original = readAll(in);
    AEGIS_ASSERT(!original.empty());
    const std::filesystem::path p(in);
    const std::string alias = (p.parent_path() / "." / p.filename()).string();
    for (const std::string& out : {in, alias}) {
        DPIEngine e(DPIEngine::Config{});
        AEGIS_ASSERT(e.initialize());
        AEGIS_ASSERT(!e.processFile(in, out));
        AEGIS_ASSERT(readAll(in) == original);
        AEGIS_ASSERT_EQ(e.getPipelineStats().buffers_outstanding, uint64_t{0});
    }
    removeArtifacts({in});
}

// Regression (PR #1 review): the benchmark used fixed temp PCAP paths, so
// concurrent runs truncated and deleted each other's corpus (reproduced:
// 4 of 5 rounds of two concurrent `--only pipeline` runs failed). It now
// uses makeUniqueTempDir(); concurrent callers must get distinct, new
// directories.
void testUniqueTempDirsUnderConcurrency() {
    std::cout << "[Test] Unique per-invocation temp directories under concurrency..." << std::endl;
    constexpr int kThreads = 8, kPerThread = 25;
    std::vector<std::vector<std::filesystem::path>> made(kThreads);
    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([&, t] {
            for (int i = 0; i < kPerThread; ++i) made[t].push_back(makeUniqueTempDir("uniq_test"));
        });
    }
    for (auto& th : threads) th.join();
    std::set<std::string> names;
    for (const auto& v : made) {
        for (const auto& d : v) {
            AEGIS_ASSERT(std::filesystem::is_directory(d));
            AEGIS_ASSERT(std::filesystem::is_empty(d));
            names.insert(d.string());
        }
    }
    AEGIS_ASSERT_EQ(names.size(), static_cast<size_t>(kThreads * kPerThread));
    for (const auto& n : names) {
        std::error_code ec;
        std::filesystem::remove_all(n, ec);
    }
}

// Regression (PR #1 review): a write error that only surfaces when the output
// is flushed or closed at the end of the run must fail processFile(). A
// close()-only failure (delayed write errors on e.g. NFS) cannot be injected
// portably; on Linux /dev/full makes the final flush fail, which exercises
// the same end-of-run accounting.
void testEngineEndOfRunWriteErrorFailsRun() {
#if defined(__linux__)
    if (!std::filesystem::exists("/dev/full")) {
        std::cout << "[Test] End-of-run write error: skipped (/dev/full not available)" << std::endl;
        return;
    }
    std::cout << "[Test] End-of-run write error (output = /dev/full) fails the run..." << std::endl;
    CorpusOptions opt;
    opt.num_flows = 20;   // output fits in the 1 MiB buffer: the only write is at flush
    auto corpus = generateCorpus(opt);
    const std::string in = tempPath("devfull_in.pcap");
    AEGIS_ASSERT(writePcap(in, corpusRecords(corpus)));
    DPIEngine e(DPIEngine::Config{});
    AEGIS_ASSERT(e.initialize());
    AEGIS_ASSERT(!e.processFile(in, "/dev/full"));
    const auto s = e.getPipelineStats();
    AEGIS_ASSERT(s.write_errors > 0);
    AEGIS_ASSERT_EQ(s.packets_read, static_cast<uint64_t>(corpus.size()));
    AEGIS_ASSERT_EQ(s.buffers_outstanding, uint64_t{0});
    removeArtifacts({in});
#else
    std::cout << "[Test] End-of-run write error: skipped (needs Linux /dev/full)" << std::endl;
#endif
}

void testEngineStopDuringIngestion() {
    CorpusOptions opt;
    opt.num_flows = scaled(6000, 800);
    auto corpus = generateCorpus(opt);
    const std::string in = tempPath("corpus_stop.pcap");
    AEGIS_ASSERT(writePcap(in, corpusRecords(corpus)));
    const int rounds = static_cast<int>(scaled(24, 8));
    std::cout << "[Test] Engine stop() during active ingestion, " << rounds << " rounds over "
              << corpus.size() << " packets..." << std::endl;
    int stopped_early = 0;
    for (int i = 0; i < rounds; ++i) {
        const int lbs = 1 + i % 2, wpl = 1 + i % 3;
        auto r = runEngine(in, tempPath("corpus_stop_out.pcap"), lbs, wpl, true, i % 6);
        verifyRun(corpus, r, false);
        if (r.stats.packets_read < corpus.size()) ++stopped_early;
    }
    std::cout << "  rounds stopped before EOF: " << stopped_early << "/" << rounds << std::endl;
    removeArtifacts({in, tempPath("corpus_stop_out.pcap")});
}

void testEngineRepeatedRunsAndLifecycle() {
    const int runs = static_cast<int>(scaled(25, 6));
    std::cout << "[Test] Engine repeated runs (" << runs << ") and lifecycle edge cases..." << std::endl;
    CorpusOptions opt;
    opt.num_flows = 120;
    auto corpus = generateCorpus(opt);
    const std::string in = tempPath("corpus_repeat.pcap");
    AEGIS_ASSERT(writePcap(in, corpusRecords(corpus)));
    for (int i = 0; i < runs; ++i) {
        auto r = runEngine(in, tempPath("corpus_repeat_out.pcap"), 1 + i % 3, 1 + i % 2, true);
        verifyRun(corpus, r, true);
    }
    removeArtifacts({in, tempPath("corpus_repeat_out.pcap")});

    {   // stop() without ever starting; double stop; destructor.
        DPIEngine e(DPIEngine::Config{});
        AEGIS_ASSERT(e.initialize());
        e.stop();
        e.stop();
    }
    {   // start() + external feeding through LB queues + waitForCompletion().
        DPIEngine::Config cfg;
        cfg.workers_per_lb = 2;
        DPIEngine e(cfg);
        AEGIS_ASSERT(e.initialize());
        Watchdog::EngineScope watch(e);
        e.blockDomain("*.blocked.example");
        e.start();
        PacketBufferPool& pool = e.getPacketPool();
        size_t pushed = 0;
        for (const auto& c : corpus) {
            if (!c.parse_ok) continue;
            int32_t b = pool.acquireBlock();
            AEGIS_ASSERT(b >= 0);
            std::memcpy(pool.getBlockData(static_cast<uint32_t>(b)), c.record.data.data(), c.record.data.size());
            PacketView v;
            AEGIS_ASSERT(PacketParser::parse(static_cast<uint32_t>(b), pool.getBlockData(static_cast<uint32_t>(b)),
                                             c.record.data.size(), c.record.ts_sec, 0, v));
            AEGIS_ASSERT(e.getLBManager()->getLBForPacket(v.tuple).getInputQueue().blockingPush(v));
            ++pushed;
        }
        e.waitForCompletion();
        const auto s = e.getPipelineStats();
        AEGIS_ASSERT_EQ(s.packets_processed, static_cast<uint64_t>(pushed));
        AEGIS_ASSERT_EQ(s.buffers_outstanding, uint64_t{0});
        AEGIS_ASSERT_EQ(s.write_errors, uint64_t{0}); // no output file: forwarded packets are discarded
        AEGIS_ASSERT(s.packets_dropped > 0);
    }
}

// Opt-in self-test of the stall watchdog (not part of the default run or of
// CTest). Starts a pipeline and deliberately never closes its inputs: a real
// "missing close" stall. Expected outcome with AEGIS_TEST_WATCHDOG_SEC=N set:
// two identical snapshots, "no forward progress", abort (non-zero exit).
void testWatchdogSelfTest() {
    std::cout << "[Test] Watchdog self-test: pipeline started, inputs never closed..." << std::endl;
    if (readEnv("AEGIS_TEST_WATCHDOG_SEC").empty()) {
        std::cout << "  AEGIS_TEST_WATCHDOG_SEC not set; nothing to test" << std::endl;
        return;
    }
    DPIEngine::Config cfg;
    cfg.workers_per_lb = 2;
    DPIEngine e(cfg);
    AEGIS_ASSERT(e.initialize());
    Watchdog::EngineScope watch(e);
    e.start();
    for (;;) std::this_thread::sleep_for(std::chrono::seconds(1)); // the watchdog must end this
}

// ============================================================================
// Runner
// ============================================================================

int main(int argc, char** argv) {
    const std::map<std::string, std::vector<std::function<void()>>> groups = {
        {"queue", {testLockFreeQueueBasic, testQueueCapacityBoundaries, testQueueWraparound,
                   testQueueMoveOnlyOwnership, testQueueCloseEmpty, testQueueCloseNonEmptyDrains,
                   testQueueBlockingPopUnblocksOnClose, testQueueBlockingPushUnblocksOnCancel,
                   testQueueCloseContract, testQueueCloseContractCheckComplete, testQueueCancelAccounting,
                   testLockFreeQueueConcurrency, testQueueCloseRaceNoLoss}},
        {"pool", {testPacketPoolBasic, testPacketPoolMisuseDetection, testPacketPoolExhaustion,
                  testPacketPoolCrossThread}},
        {"parser", {testPacketParserBasic, testPacketParserMalformedAndProtocols}},
        {"tracker", {testConnectionTrackerBasic}},
        {"rules", {testRuleManagerRCUAndCIDR, testRuleSemantics, testRulesWhitespacePaddedPortAndCidr}},
        {"dispatch", {testDispatchSymmetryAndSpread}},
        {"worker", {testPipelineBasic, testStageDrainsQueuedInputOnStop, testWorkerDoesNotAbandonWhenOutputFull}},
        {"engine", {testDPIEngineEndToEnd, testEngineCorpusTopologies, testEngineBackpressureLargeCorpus,
                    testEngineInputErrors, testEngineStopDuringIngestion, testEngineRepeatedRunsAndLifecycle,
                    testEngineInitializeRetryAfterRulesFailure, testPcapReadFailureClassification,
                    testEnginePartialStartupFailureCleanup, testEngineRejectsSameInputAndOutput,
                    testUniqueTempDirsUnderConcurrency, testEngineEndOfRunWriteErrorFailsRun}},
        {"alloc", {testHotPathAllocationFree}},
        {"watchdog_selftest", {testWatchdogSelfTest}}, // opt-in only, never in `order`
    };
    const std::vector<std::string> order = {"queue", "pool", "parser", "tracker", "rules",
                                            "dispatch", "worker", "engine", "alloc"};

    std::vector<std::string> selected;
    for (int i = 1; i < argc; ++i) selected.emplace_back(argv[i]);
    if (selected.empty()) selected = order;

    std::thread watchdog;
    const std::string watchdog_env = readEnv("AEGIS_TEST_WATCHDOG_SEC");
    if (!watchdog_env.empty()) {
        const int sec = std::atoi(watchdog_env.c_str());
        if (sec > 0) watchdog = std::thread(Watchdog::run, sec);
    }

    size_t executed = 0;
    for (const auto& g : selected) {
        auto it = groups.find(g);
        if (it == groups.end()) {
            std::cerr << "Unknown test group: " << g << std::endl;
            return 2;
        }
        for (size_t k = 0; k < it->second.size(); ++k) {
            Watchdog::setLabel(g + " #" + std::to_string(k + 1));
            it->second[k]();
            ++executed;
        }
    }
    if (watchdog.joinable()) {
        Watchdog::stop_flag.store(true, std::memory_order_release);
        watchdog.join();
    }
    std::cout << "All Aegis Tests Passed Successfully! (" << executed << " test functions)" << std::endl;
    return 0;
}
