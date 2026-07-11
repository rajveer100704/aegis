#ifndef PACKET_VIEW_H
#define PACKET_VIEW_H

#include <cstdint>
#include <cstddef>
#include <string_view>
#include <array>
#include "types.h"

namespace Aegis {

struct EthernetView {
    std::array<uint8_t, 6> dest_mac{};
    std::array<uint8_t, 6> src_mac{};
    uint16_t ether_type = 0;
};

struct IPv4View {
    uint32_t src_ip = 0;
    uint32_t dest_ip = 0;
    uint8_t protocol = 0;
    uint8_t ttl = 0;
};

struct TCPView {
    uint16_t src_port = 0;
    uint16_t dest_port = 0;
    uint32_t seq_number = 0;
    uint32_t ack_number = 0;
    uint8_t tcp_flags = 0;
};

struct UDPView {
    uint16_t src_port = 0;
    uint16_t dest_port = 0;
};

struct PacketView {
    uint32_t block_idx = 0xFFFFFFFF;
    const uint8_t* buffer = nullptr;
    size_t total_length = 0;

    bool has_ip = false;
    bool has_tcp = false;
    bool has_udp = false;

    EthernetView eth{};
    IPv4View ip{};
    TCPView tcp{};
    UDPView udp{};

    size_t payload_offset = 0;
    size_t payload_length = 0;

    FiveTuple tuple{};
    PacketAction action = PacketAction::FORWARD;
    uint32_t ts_sec = 0;
    uint32_t ts_usec = 0;

    // Zero-copy representation of payload data
    [[nodiscard]] std::string_view payload() const noexcept {
        if (!buffer || payload_length == 0 || payload_offset >= total_length) {
            return std::string_view{};
        }
        return std::string_view(reinterpret_cast<const char*>(buffer + payload_offset), payload_length);
    }
};

} // namespace Aegis

#endif // PACKET_VIEW_H
