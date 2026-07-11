#include <iostream>
#include <chrono>
#include <vector>
#include <numeric>
#include <algorithm>
#include <cstring>
#include <thread>
#include <iomanip>
#include "lock_free_queue.h"
#include "packet_pool.h"
#include "packet_parser.h"
#include "connection_tracker.h"
#include "fast_path.h"
#include "load_balancer.h"
#include "dpi_engine.h"

using namespace Aegis;

void benchmarkLockFreeQueue() {
    std::cout << "\n=== BENCHMARKING LOCK-FREE SPSC QUEUE ===" << std::endl;
    LockFreeSPSCQueue<int, 65536> queue;
    
    constexpr int kIterations = 10000000;
    std::vector<uint64_t> latencies;
    latencies.reserve(10000); // Sample a subset for latency statistics
    
    std::thread producer([&]() {
        for (int i = 0; i < kIterations; ++i) {
            while (!queue.push(i)) {
                std::this_thread::yield();
            }
        }
    });

    std::thread consumer([&]() {
        int val = 0;
        auto start_total = std::chrono::high_resolution_clock::now();
        
        for (int i = 0; i < kIterations; ++i) {
            bool sampled = (i % 1000 == 0 && latencies.size() < 10000);
            auto start_op = std::chrono::high_resolution_clock::now();
            
            while (!queue.pop(val)) {
                std::this_thread::yield();
            }
            
            if (sampled) {
                auto end_op = std::chrono::high_resolution_clock::now();
                latencies.push_back(std::chrono::duration_cast<std::chrono::nanoseconds>(end_op - start_op).count());
            }
        }
        
        auto end_total = std::chrono::high_resolution_clock::now();
        double elapsed_sec = std::chrono::duration<double>(end_total - start_total).count();
        double throughput = kIterations / elapsed_sec / 1e6; // Mops/sec
        
        std::cout << "  Throughput : " << std::fixed << std::setprecision(2) << throughput << " million operations/sec" << std::endl;
        
        if (!latencies.empty()) {
            std::sort(latencies.begin(), latencies.end());
            uint64_t sum = std::accumulate(latencies.begin(), latencies.end(), 0ULL);
            double avg = static_cast<double>(sum) / latencies.size();
            std::cout << "  Latency (Avg) : " << avg << " ns" << std::endl;
            std::cout << "  Latency (p50) : " << latencies[latencies.size() / 2] << " ns" << std::endl;
            std::cout << "  Latency (p95) : " << latencies[static_cast<size_t>(latencies.size() * 0.95)] << " ns" << std::endl;
            std::cout << "  Latency (p99) : " << latencies[static_cast<size_t>(latencies.size() * 0.99)] << " ns" << std::endl;
        }
    });

    producer.join();
    consumer.join();
}

void benchmarkPacketBufferPool() {
    std::cout << "\n=== BENCHMARKING PACKET BUFFER POOL ===" << std::endl;
    PacketBufferPool pool;
    
    constexpr int kIterations = 5000000;
    auto start = std::chrono::high_resolution_clock::now();
    
    for (int i = 0; i < kIterations; ++i) {
        int32_t idx = pool.acquireBlock();
        if (idx != -1) {
            pool.releaseBlock(static_cast<uint32_t>(idx));
        }
    }
    
    auto end = std::chrono::high_resolution_clock::now();
    double elapsed_sec = std::chrono::duration<double>(end - start).count();
    double throughput = kIterations / elapsed_sec / 1e6;
    double latency = (elapsed_sec * 1e9) / kIterations;
    
    std::cout << "  Throughput    : " << std::fixed << std::setprecision(2) << throughput << " million acquire/release cycles/sec" << std::endl;
    std::cout << "  Cycle Latency : " << latency << " ns" << std::endl;
}

void benchmarkPacketParser() {
    std::cout << "\n=== BENCHMARKING ZERO-COPY PACKET PARSER ===" << std::endl;
    
    // Construct mock raw packet (Ethernet 14B + IPv4 20B + TCP 20B + Payload)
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

    constexpr int kIterations = 2000000;
    auto start = std::chrono::high_resolution_clock::now();
    
    PacketView view;
    for (int i = 0; i < kIterations; ++i) {
        PacketParser::parse(0, pkt.data(), pkt.size(), 1700000000, 123456, view);
    }
    
    auto end = std::chrono::high_resolution_clock::now();
    double elapsed_sec = std::chrono::duration<double>(end - start).count();
    double throughput = kIterations / elapsed_sec / 1e6;
    double latency = (elapsed_sec * 1e9) / kIterations;
    
    std::cout << "  Throughput     : " << std::fixed << std::setprecision(2) << throughput << " million parsed packets/sec" << std::endl;
    std::cout << "  Parser Latency : " << latency << " ns/packet" << std::endl;
}

int main() {
    std::cout << "=================================================" << std::endl;
    std::cout << "        AEGIS FRAMEWORK PERFORMANCE BENCHMARKS   " << std::endl;
    std::cout << "=================================================" << std::endl;
    
    benchmarkLockFreeQueue();
    benchmarkPacketBufferPool();
    benchmarkPacketParser();
    
    std::cout << "=================================================" << std::endl;
    return 0;
}
