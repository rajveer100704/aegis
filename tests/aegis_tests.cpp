#include <iostream>
#include <cstdlib>
#include <thread>
#include <vector>
#include <cstring>
#include "lock_free_queue.h"
#include "packet_pool.h"
#include "packet_view.h"
#include "packet_parser.h"
#include "connection_tracker.h"
#include "rule_manager.h"
#include "fast_path.h"
#include "load_balancer.h"
#include "dpi_engine.h"

#define AEGIS_ASSERT(expr) \
    do { \
        if (!(expr)) { \
            std::cerr << "Assertion failed: " << #expr << " at " << __FILE__ << ":" << __LINE__ << std::endl; \
            std::abort(); \
        } \
    } while (0)

using namespace Aegis;

void testLockFreeQueueBasic() {
    std::cout << "[Test] Running SPSC Queue Basic..." << std::endl;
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
}

void testLockFreeQueueConcurrency() {
    std::cout << "[Test] Running SPSC Queue Concurrency..." << std::endl;
    LockFreeSPSCQueue<int, 1024> queue;

    constexpr int kNumElements = 100000;
    std::thread producer([&]() {
        for (int i = 0; i < kNumElements; ++i) {
            while (!queue.push(i)) {
                std::this_thread::yield();
            }
        }
    });

    std::thread consumer([&]() {
        for (int i = 0; i < kNumElements; ++i) {
            int val = -1;
            while (!queue.pop(val)) {
                std::this_thread::yield();
            }
            AEGIS_ASSERT(val == i);
        }
    });

    producer.join();
    consumer.join();
    AEGIS_ASSERT(queue.empty());
}

void testPacketPoolBasic() {
    std::cout << "[Test] Running Packet Pool Basic..." << std::endl;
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
    // Since ref count dropped to 0, it was returned
    AEGIS_ASSERT(pool.getFreeCount() == PacketBufferPool::PoolSize - 1);

    // In a FIFO pool, the released index is returned to the tail.
    // The next acquired block will be the next sequential free block (2).
    int32_t idx3 = pool.acquireBlock();
    AEGIS_ASSERT(idx3 == 2);
    uint8_t* ptr3 = pool.getBlockData(idx3);
    AEGIS_ASSERT(ptr3 != nullptr);
}

void testPacketParserBasic() {
    std::cout << "[Test] Running Packet Parser Basic..." << std::endl;
    
    // Construct mock raw packet (Ethernet 14B + IPv4 20B + TCP 20B + Payload)
    std::vector<uint8_t> pkt(14 + 20 + 20 + 10, 0);
    
    // Ethernet: dest_mac, src_mac, ethertype (0x0800)
    uint8_t dest_mac[6] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55};
    uint8_t src_mac[6] = {0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB};
    std::memcpy(pkt.data(), dest_mac, 6);
    std::memcpy(pkt.data() + 6, src_mac, 6);
    pkt[12] = 0x08; pkt[13] = 0x00; // Big-endian EtherType
    
    // IPv4: version/ihl (0x45), total length (50B = 0x0032), protocol (6), IPs
    pkt[14] = 0x45;
    pkt[16] = 0x00; pkt[17] = 50; // Total length
    pkt[23] = 6; // TCP
    // Src IP: 192.168.1.1 (C0 A8 01 01)
    pkt[26] = 192; pkt[27] = 168; pkt[28] = 1; pkt[29] = 1;
    // Dst IP: 10.0.0.1 (0A 00 00 01)
    pkt[30] = 10; pkt[31] = 0; pkt[32] = 0; pkt[33] = 1;
    
    // TCP: ports (1234 = 0x04D2, 443 = 0x01BB), seq (100), flags (SYN = 0x02), offset (5)
    // Src Port
    pkt[34] = 0x04; pkt[35] = 0xD2;
    // Dst Port
    pkt[36] = 0x01; pkt[37] = 0xBB;
    // Data offset = 5 words (20B)
    pkt[46] = 0x50; // Data offset (upper 4 bits)
    pkt[47] = 0x02; // SYN flag
    
    // Payload: "Hello TLS!"
    const char* payload_str = "Hello TLS!";
    std::memcpy(pkt.data() + 54, payload_str, 10);
    
    PacketView view;
    bool success = PacketParser::parse(0, pkt.data(), pkt.size(), 1700000000, 123456, view);
    
    AEGIS_ASSERT(success);
    AEGIS_ASSERT(view.has_ip);
    AEGIS_ASSERT(view.has_tcp);
    AEGIS_ASSERT(!view.has_udp);
    
    // Check MACs
    AEGIS_ASSERT(view.eth.dest_mac[0] == 0x00 && view.eth.dest_mac[5] == 0x55);
    AEGIS_ASSERT(view.eth.src_mac[0] == 0x66 && view.eth.src_mac[5] == 0xBB);
    
    // Check IPs (host byte order)
    AEGIS_ASSERT(view.ip.src_ip == 0xC0A80101);
    AEGIS_ASSERT(view.ip.dest_ip == 0x0A000001);
    
    // Check Ports
    AEGIS_ASSERT(view.tcp.src_port == 1234);
    AEGIS_ASSERT(view.tcp.dest_port == 443);
    AEGIS_ASSERT(view.tcp.tcp_flags == 0x02);
    
    // Check Payload
    AEGIS_ASSERT(view.payload() == "Hello TLS!");
    AEGIS_ASSERT(view.payload_length == 10);
}

void testConnectionTrackerBasic() {
    std::cout << "[Test] Running Connection Tracker Basic..." << std::endl;
    ConnectionTracker tracker(0);

    AEGIS_ASSERT(tracker.getActiveCount() == 0);

    FiveTuple tuple = {0x01020304, 0x05060708, 80, 12345, 6};
    Connection* conn = tracker.getOrCreateConnection(tuple);
    AEGIS_ASSERT(conn != nullptr);
    AEGIS_ASSERT(tracker.getActiveCount() == 1);
    
    // Check fields
    AEGIS_ASSERT(conn->tuple == tuple);
    AEGIS_ASSERT(conn->state == ConnectionState::NEW);

    // Classify
    tracker.classifyConnection(conn, AppType::HTTP, "google.com");
    AEGIS_ASSERT(conn->app_type == AppType::HTTP);
    AEGIS_ASSERT(conn->state == ConnectionState::CLASSIFIED);
    AEGIS_ASSERT(std::string_view(conn->sni) == "google.com");

    // Bidirectional lookup check
    Connection* forward = tracker.getConnection(tuple);
    Connection* reverse = tracker.getConnection(tuple.reverse());
    AEGIS_ASSERT(forward == conn);
    AEGIS_ASSERT(reverse == conn);

    // Update connection
    tracker.updateConnection(conn, 100, true);
    AEGIS_ASSERT(conn->packets_out == 1);
    AEGIS_ASSERT(conn->bytes_out == 100);

    // Eviction test (0 second timeout expires immediately)
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
    size_t removed = tracker.cleanupStale(std::chrono::seconds(0));
    AEGIS_ASSERT(removed == 1);
    AEGIS_ASSERT(tracker.getActiveCount() == 0);
    AEGIS_ASSERT(tracker.getConnection(tuple) == nullptr);
}

void testPipelineBasic() {
    std::cout << "[Test] Running Multi-threaded Pipeline Integration..." << std::endl;
    
    RuleManager rule_manager;
    
    // Create output queues (Worker-to-Writer SPSC)
    LockFreeSPSCQueue<PacketView, 8192> out_queue_0;
    std::vector<LockFreeSPSCQueue<PacketView, 8192>*> output_queues = {&out_queue_0};

    // Instantiate worker cores
    WorkerManager wm(1, &rule_manager, output_queues);
    auto worker_queues = wm.getQueuePtrs();

    // Instantiate load balancer
    LBManager lbm(1, 1, worker_queues);

    // Start pipeline threads
    wm.startAll();
    lbm.startAll();

    // Prepare mock packet
    std::vector<uint8_t> pkt(14 + 20 + 20 + 10, 0);
    uint8_t dest_mac[6] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55};
    uint8_t src_mac[6] = {0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB};
    std::memcpy(pkt.data(), dest_mac, 6);
    std::memcpy(pkt.data() + 6, src_mac, 6);
    pkt[12] = 0x08; pkt[13] = 0x00;
    pkt[14] = 0x45;
    pkt[16] = 0x00; pkt[17] = 50;
    pkt[23] = 6;
    pkt[26] = 192; pkt[27] = 168; pkt[28] = 1; pkt[29] = 1;
    pkt[30] = 10; pkt[31] = 0; pkt[32] = 0; pkt[33] = 1;
    pkt[34] = 0x04; pkt[35] = 0xD2;
    pkt[36] = 0x01; pkt[37] = 0xBB;
    pkt[46] = 0x50;
    pkt[47] = 0x02;
    const char* payload_str = "Hello TLS!";
    std::memcpy(pkt.data() + 54, payload_str, 10);

    // Parse packet onto a view
    PacketView view;
    bool parsed = PacketParser::parse(0, pkt.data(), pkt.size(), 1700000000, 123456, view);
    AEGIS_ASSERT(parsed);

    // Push into Load Balancer
    LoadBalancer& lb = lbm.getLB(0);
    AEGIS_ASSERT(lb.getInputQueue().push(view));

    // Wait for packet to be processed through the SPSC pipeline (LB -> Worker -> Writer SPSC)
    PacketView out_view;
    bool success = false;
    for (int i = 0; i < 200; ++i) {
        if (out_queue_0.pop(out_view)) {
            success = true;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }

    AEGIS_ASSERT(success);
    AEGIS_ASSERT(out_view.has_ip);
    AEGIS_ASSERT(out_view.has_tcp);
    AEGIS_ASSERT(out_view.action == PacketAction::FORWARD);
    AEGIS_ASSERT(out_view.payload() == "Hello TLS!");

    // Stop threads
    lbm.stopAll();
    wm.stopAll();
}

void testDPIEngineEndToEnd() {
    std::cout << "[Test] Running End-To-End DPIEngine Orchestration..." << std::endl;

    DPIEngine::Config config;
    config.num_load_balancers = 1;
    config.workers_per_lb = 2;
    config.verbose = false;

    DPIEngine engine(config);
    AEGIS_ASSERT(engine.initialize());

    // Block a mock domain to test rule application
    engine.blockDomain("blocked.com");

    // Process actual sample_capture.pcap file
    bool success = engine.processFile("samples/sample_capture.pcap", "output.pcap");
    AEGIS_ASSERT(success);

    // Verify stats
    auto report = engine.generateReport();
    std::cout << report << std::endl;

    AEGIS_ASSERT(engine.getStats().total_processed > 0);
}

void testRuleManagerRCUAndCIDR() {
    std::cout << "[Test] Running RuleManager RCU and CIDR Subnet..." << std::endl;
    
    RuleManager rm;
    
    // Test CIDR blocking
    rm.blockSubnet("192.168.1.0/24");
    
    // 192.168.1.5 in host byte order: 0xC0A80105
    AEGIS_ASSERT(rm.isIPBlocked(0xC0A80105));
    
    // 192.168.2.5 in host byte order: 0xC0A80205
    AEGIS_ASSERT(!rm.isIPBlocked(0xC0A80205));
    
    // Test RCU concurrent reader/writer safety
    std::atomic<bool> running{true};
    std::thread reader([&]() {
        while (running.load(std::memory_order_relaxed)) {
            auto reason = rm.shouldBlock(0xC0A80105, 80, AppType::HTTP, "example.com");
            AEGIS_ASSERT(reason.has_value());
        }
    });
    
    // Re-write rules concurrently from the main thread
    for (int i = 0; i < 50; ++i) {
        rm.blockIP(0x0A000000 + i);
        std::this_thread::sleep_for(std::chrono::microseconds(50));
    }
    
    running.store(false, std::memory_order_release);
    reader.join();
    
    AEGIS_ASSERT(rm.getStats().blocked_ips == 51); // 1 subnet + 50 IPs
}

int main() {
    testLockFreeQueueBasic();
    testLockFreeQueueConcurrency();
    testPacketPoolBasic();
    testPacketParserBasic();
    testConnectionTrackerBasic();
    testPipelineBasic();
    testDPIEngineEndToEnd();
    testRuleManagerRCUAndCIDR();
    std::cout << "All Aegis Tests Passed Successfully!" << std::endl;
    return 0;
}
