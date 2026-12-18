#ifndef AEGIS_TYPES_H
#define AEGIS_TYPES_H

#include <cstdint>
#include <string>
#include <functional>
#include <chrono>
#include <vector>
#include <atomic>
#include <optional>
#include <string_view>
#include <array>

namespace Aegis {

// ============================================================================
// Five-Tuple: Uniquely identifies a connection/flow
// ============================================================================
struct FiveTuple {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t  protocol;  // TCP=6, UDP=17
    
    bool operator==(const FiveTuple& other) const noexcept {
        return src_ip == other.src_ip &&
               dst_ip == other.dst_ip &&
               src_port == other.src_port &&
               dst_port == other.dst_port &&
               protocol == other.protocol;
    }
    
    // Create reverse tuple (for matching bidirectional flows)
    [[nodiscard]] FiveTuple reverse() const noexcept {
        return {dst_ip, src_ip, dst_port, src_port, protocol};
    }
    
    [[nodiscard]] std::string toString() const;
};

// Hash function for FiveTuple (used for load balancing)
struct FiveTupleHash {
    size_t operator()(const FiveTuple& tuple) const noexcept {
        size_t h = 0;
        h ^= std::hash<uint32_t>{}(tuple.src_ip) + 0x9e3779b9 + (h << 6) + (h >> 2);
        h ^= std::hash<uint32_t>{}(tuple.dst_ip) + 0x9e3779b9 + (h << 6) + (h >> 2);
        h ^= std::hash<uint16_t>{}(tuple.src_port) + 0x9e3779b9 + (h << 6) + (h >> 2);
        h ^= std::hash<uint16_t>{}(tuple.dst_port) + 0x9e3779b9 + (h << 6) + (h >> 2);
        h ^= std::hash<uint8_t>{}(tuple.protocol) + 0x9e3779b9 + (h << 6) + (h >> 2);
        return h;
    }
};

// Direction-independent flow hash used for pipeline dispatch.
// flowHash(t) == flowHash(t.reverse()), so both directions of a connection
// are routed to the same load balancer and the same worker (whose
// ConnectionTracker owns that flow). The final avalanche step (splitmix64
// finaliser) decorrelates the low bits so that successive modulo reductions
// (LB index, then worker index) select independent bits.
[[nodiscard]] inline uint64_t flowHash(const FiveTuple& t) noexcept {
    uint64_t a = (static_cast<uint64_t>(t.src_ip) << 16) | t.src_port;
    uint64_t b = (static_cast<uint64_t>(t.dst_ip) << 16) | t.dst_port;
    if (a > b) { uint64_t tmp = a; a = b; b = tmp; }
    uint64_t x = a * 0x9E3779B97F4A7C15ULL ^ (b + 0x632BE59BD9B4E019ULL + t.protocol);
    x ^= x >> 30; x *= 0xBF58476D1CE4E5B9ULL;
    x ^= x >> 27; x *= 0x94D049BB133111EBULL;
    x ^= x >> 31;
    return x;
}

// ============================================================================
// Application Classification
// ============================================================================
enum class AppType {
    UNKNOWN = 0,
    HTTP,
    HTTPS,
    DNS,
    TLS,
    QUIC,
    // Specific applications (detected via SNI)
    GOOGLE,
    FACEBOOK,
    YOUTUBE,
    TWITTER,
    INSTAGRAM,
    NETFLIX,
    AMAZON,
    MICROSOFT,
    APPLE,
    WHATSAPP,
    TELEGRAM,
    TIKTOK,
    SPOTIFY,
    ZOOM,
    DISCORD,
    GITHUB,
    CLOUDFLARE,
    APP_COUNT  // Keep this last for counting
};

[[nodiscard]] std::string appTypeToString(AppType type);
[[nodiscard]] AppType sniToAppType(std::string_view sni) noexcept;

// ============================================================================
// Connection State
// ============================================================================
enum class ConnectionState {
    NEW,
    ESTABLISHED,
    CLASSIFIED,
    BLOCKED,
    CLOSED
};

// ============================================================================
// Packet Action (what to do with the packet)
// ============================================================================
enum class PacketAction {
    FORWARD,    // Send to internet
    DROP,       // Block/drop the packet
    INSPECT,    // Needs further inspection
    LOG_ONLY    // Forward but log
};

// ============================================================================
// Connection Entry (tracked per flow, kept POD to avoid heap allocation)
// ============================================================================
struct Connection {
    FiveTuple tuple;
    ConnectionState state = ConnectionState::NEW;
    AppType app_type = AppType::UNKNOWN;
    
    // Fixed size character array for SNI representation, avoiding heap strings
    char sni[128] = {0};
    uint8_t sni_len = 0;
    
    // TCP stream reassembly scratch buffer
    char tcp_assembly_buf[512] = {0};
    uint16_t tcp_assembly_len = 0;
    uint32_t tcp_assembly_seq = 0;
    
    uint64_t packets_in = 0;
    uint64_t packets_out = 0;
    uint64_t bytes_in = 0;
    uint64_t bytes_out = 0;
    
    std::chrono::steady_clock::time_point first_seen;
    std::chrono::steady_clock::time_point last_seen;
    
    PacketAction action = PacketAction::FORWARD;
    
    // For TCP state tracking
    bool syn_seen = false;
    bool syn_ack_seen = false;
    bool fin_seen = false;
};

// ============================================================================
// Statistics
// ============================================================================
struct AegisStats {
    std::atomic<uint64_t> total_packets{0};
    std::atomic<uint64_t> total_bytes{0};
    std::atomic<uint64_t> forwarded_packets{0};
    std::atomic<uint64_t> dropped_packets{0};
    std::atomic<uint64_t> tcp_packets{0};
    std::atomic<uint64_t> udp_packets{0};
    std::atomic<uint64_t> other_packets{0};
    std::atomic<uint64_t> active_connections{0};
    std::atomic<uint64_t> parse_errors{0};
    
    AegisStats() = default;
    AegisStats(const AegisStats&) = delete;
    AegisStats& operator=(const AegisStats&) = delete;
};

} // namespace Aegis

#endif // AEGIS_TYPES_H
