#ifndef PACKET_PARSER_H
#define PACKET_PARSER_H

#include <cstdint>
#include <string>
#include <array>
#include "packet_view.h"

namespace Aegis {

// Ethernet Header (14 bytes)
#pragma pack(push, 1)
struct EthernetHeader {
    std::array<uint8_t, 6> dest_mac;
    std::array<uint8_t, 6> src_mac;
    uint16_t ether_type;
};

// IPv4 Header (20 bytes minimum)
struct IPv4Header {
    uint8_t  version_ihl;      // Version (4 bits) + Header Length (4 bits)
    uint8_t  tos;              // Type of Service
    uint16_t total_length;     // Total packet length
    uint16_t identification;   // Fragment identification
    uint16_t flags_fragment;   // Flags (3 bits) + Fragment Offset (13 bits)
    uint8_t  ttl;              // Time To Live
    uint8_t  protocol;         // Protocol (6=TCP, 17=UDP)
    uint16_t checksum;         // Header checksum
    uint32_t src_ip;           // Source IP address
    uint32_t dest_ip;          // Destination IP address
};

// TCP Header (20 bytes minimum)
struct TCPHeader {
    uint16_t src_port;         // Source port
    uint16_t dest_port;        // Destination port
    uint32_t seq_number;       // Sequence number
    uint32_t ack_number;       // Acknowledgment number
    uint8_t  data_offset;      // Data offset (4 bits) + Reserved (4 bits)
    uint8_t  flags;            // TCP flags (SYN, ACK, FIN, etc.)
    uint16_t window;           // Window size
    uint16_t checksum;         // Checksum
    uint16_t urgent_pointer;   // Urgent pointer
};

// UDP Header (8 bytes)
struct UDPHeader {
    uint16_t src_port;         // Source port
    uint16_t dest_port;        // Destination port
    uint16_t length;           // Length of UDP header + data
    uint16_t checksum;         // Checksum
};
#pragma pack(pop)

// Class to parse raw packets into zero-copy PacketViews
class PacketParser {
public:
    // Parse a raw buffer frame into a PacketView. Returns false if parsing fails/malformed.
    static bool parse(uint32_t block_idx, const uint8_t* buffer, size_t length,
                      uint32_t ts_sec, uint32_t ts_usec, PacketView& view) noexcept;
    
    // Numeric to human-readable formatters (called outside the hot path)
    static std::string macToString(const std::array<uint8_t, 6>& mac);
    static std::string ipToString(uint32_t ip);
    static std::string protocolToString(uint8_t protocol);
    static std::string tcpFlagsToString(uint8_t flags);
    
private:
    static bool parseEthernet(const uint8_t* data, size_t len, PacketView& view, size_t& offset) noexcept;
    static bool parseIPv4(const uint8_t* data, size_t len, PacketView& view, size_t& offset) noexcept;
    static bool parseTCP(const uint8_t* data, size_t len, PacketView& view, size_t& offset) noexcept;
    static bool parseUDP(const uint8_t* data, size_t len, PacketView& view, size_t& offset) noexcept;
};

// TCP Flag constants
namespace TCPFlags {
    constexpr uint8_t FIN = 0x01;
    constexpr uint8_t SYN = 0x02;
    constexpr uint8_t RST = 0x04;
    constexpr uint8_t PSH = 0x08;
    constexpr uint8_t ACK = 0x10;
    constexpr uint8_t URG = 0x20;
}

// Protocol numbers
namespace Protocol {
    constexpr uint8_t ICMP = 1;
    constexpr uint8_t TCP = 6;
    constexpr uint8_t UDP = 17;
}

// EtherType values
namespace EtherType {
    constexpr uint16_t IPv4 = 0x0800;
    constexpr uint16_t IPv6 = 0x86DD;
    constexpr uint16_t ARP  = 0x0806;
}

} // namespace Aegis

#endif // PACKET_PARSER_H
