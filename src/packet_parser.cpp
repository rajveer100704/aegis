#include "packet_parser.h"
#include "platform.h"
#include <sstream>
#include <iomanip>
#include <cstring>

using PortableNet::netToHost16;
using PortableNet::netToHost32;

#define ntohs(x) netToHost16(x)
#define ntohl(x) netToHost32(x)

namespace Aegis {

bool PacketParser::parse(uint32_t block_idx, const uint8_t* buffer, size_t length,
                         uint32_t ts_sec, uint32_t ts_usec, PacketView& view) noexcept {
    view = PacketView();
    view.block_idx = block_idx;
    view.buffer = buffer;
    view.total_length = length;
    view.ts_sec = ts_sec;
    view.ts_usec = ts_usec;

    if (!buffer || length == 0) {
        return false;
    }

    size_t offset = 0;

    // 1. Ethernet Header Parsing
    if (!parseEthernet(buffer, length, view, offset)) {
        return false;
    }

    // 2. IP Header Parsing (IPv4 supported, extendable to IPv6)
    if (view.eth.ether_type == EtherType::IPv4) {
        if (!parseIPv4(buffer, length, view, offset)) {
            return false;
        }

        // 3. Transport layer parsing
        if (view.ip.protocol == Protocol::TCP) {
            if (!parseTCP(buffer, length, view, offset)) {
                return false;
            }
        } else if (view.ip.protocol == Protocol::UDP) {
            if (!parseUDP(buffer, length, view, offset)) {
                return false;
            }
        }
    }

    // 4. Payload Mapping
    if (offset < length) {
        view.payload_offset = offset;
        view.payload_length = length - offset;
    } else {
        view.payload_offset = length;
        view.payload_length = 0;
    }

    // 5. 5-Tuple Construction
    if (view.has_ip) {
        view.tuple.src_ip = view.ip.src_ip;
        view.tuple.dst_ip = view.ip.dest_ip;
        view.tuple.protocol = view.ip.protocol;
        
        if (view.has_tcp) {
            view.tuple.src_port = view.tcp.src_port;
            view.tuple.dst_port = view.tcp.dest_port;
        } else if (view.has_udp) {
            view.tuple.src_port = view.udp.src_port;
            view.tuple.dst_port = view.udp.dest_port;
        } else {
            view.tuple.src_port = 0;
            view.tuple.dst_port = 0;
        }
    }

    return true;
}

bool PacketParser::parseEthernet(const uint8_t* data, size_t len, PacketView& view, size_t& offset) noexcept {
    constexpr size_t ETH_HEADER_LEN = 14;
    if (len < ETH_HEADER_LEN) return false;

    const auto* eth = reinterpret_cast<const EthernetHeader*>(data);
    
    // Copy raw bytes directly into MAC arrays
    std::memcpy(view.eth.dest_mac.data(), eth->dest_mac.data(), 6);
    std::memcpy(view.eth.src_mac.data(), eth->src_mac.data(), 6);
    
    view.eth.ether_type = ntohs(eth->ether_type);
    offset = ETH_HEADER_LEN;
    return true;
}

bool PacketParser::parseIPv4(const uint8_t* data, size_t len, PacketView& view, size_t& offset) noexcept {
    constexpr size_t MIN_IP_HEADER_LEN = 20;
    if (len < offset + MIN_IP_HEADER_LEN) return false;

    const uint8_t* ip_data = data + offset;
    const auto* ip = reinterpret_cast<const IPv4Header*>(ip_data);

    uint8_t version = (ip->version_ihl >> 4) & 0x0F;
    uint8_t ihl = ip->version_ihl & 0x0F;

    if (version != 4) return false; // Non-IPv4 not supported

    size_t ip_header_len = ihl * 4;
    if (ip_header_len < MIN_IP_HEADER_LEN || len < offset + ip_header_len) {
        return false;
    }

    // Populate IPv4 view fields
    view.ip.src_ip = ntohl(ip->src_ip);
    view.ip.dest_ip = ntohl(ip->dest_ip);
    view.ip.protocol = ip->protocol;
    view.ip.ttl = ip->ttl;
    view.has_ip = true;

    offset += ip_header_len;
    return true;
}

bool PacketParser::parseTCP(const uint8_t* data, size_t len, PacketView& view, size_t& offset) noexcept {
    constexpr size_t MIN_TCP_HEADER_LEN = 20;
    if (len < offset + MIN_TCP_HEADER_LEN) return false;

    const uint8_t* tcp_data = data + offset;
    const auto* tcp = reinterpret_cast<const TCPHeader*>(tcp_data);

    uint8_t data_offset = (tcp->data_offset >> 4) & 0x0F;
    size_t tcp_header_len = data_offset * 4;

    if (tcp_header_len < MIN_TCP_HEADER_LEN || len < offset + tcp_header_len) {
        return false;
    }

    view.tcp.src_port = ntohs(tcp->src_port);
    view.tcp.dest_port = ntohs(tcp->dest_port);
    view.tcp.seq_number = ntohl(tcp->seq_number);
    view.tcp.ack_number = ntohl(tcp->ack_number);
    view.tcp.tcp_flags = tcp->flags;
    view.has_tcp = true;

    offset += tcp_header_len;
    return true;
}

bool PacketParser::parseUDP(const uint8_t* data, size_t len, PacketView& view, size_t& offset) noexcept {
    constexpr size_t UDP_HEADER_LEN = 8;
    if (len < offset + UDP_HEADER_LEN) return false;

    const uint8_t* udp_data = data + offset;
    const auto* udp = reinterpret_cast<const UDPHeader*>(udp_data);

    view.udp.src_port = ntohs(udp->src_port);
    view.udp.dest_port = ntohs(udp->dest_port);
    view.has_udp = true;

    offset += UDP_HEADER_LEN;
    return true;
}

std::string PacketParser::macToString(const std::array<uint8_t, 6>& mac) {
    std::ostringstream ss;
    ss << std::hex << std::setfill('0');
    for (size_t i = 0; i < 6; ++i) {
        if (i > 0) ss << ":";
        ss << std::setw(2) << static_cast<int>(mac[i]);
    }
    return ss.str();
}

std::string PacketParser::ipToString(uint32_t ip) {
    // Converts host-order IP to standard dot notation
    std::ostringstream ss;
    ss << ((ip >> 24) & 0xFF) << "."
       << ((ip >> 16) & 0xFF) << "."
       << ((ip >> 8) & 0xFF) << "."
       << (ip & 0xFF);
    return ss.str();
}

std::string PacketParser::protocolToString(uint8_t protocol) {
    switch (protocol) {
        case Protocol::ICMP: return "ICMP";
        case Protocol::TCP:  return "TCP";
        case Protocol::UDP:  return "UDP";
        default: return "Unknown(" + std::to_string(protocol) + ")";
    }
}

std::string PacketParser::tcpFlagsToString(uint8_t flags) {
    std::string result;
    if (flags & TCPFlags::SYN) result += "SYN ";
    if (flags & TCPFlags::ACK) result += "ACK ";
    if (flags & TCPFlags::FIN) result += "FIN ";
    if (flags & TCPFlags::RST) result += "RST ";
    if (flags & TCPFlags::PSH) result += "PSH ";
    if (flags & TCPFlags::URG) result += "URG ";
    if (!result.empty()) result.pop_back();
    return result.empty() ? "none" : result;
}

} // namespace Aegis
