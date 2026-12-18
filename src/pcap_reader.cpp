#include "pcap_reader.h"
#include <iostream>
#include <cstring>

namespace Aegis {

constexpr uint32_t PCAP_MAGIC_NATIVE = 0xa1b2c3d4;
constexpr uint32_t PCAP_MAGIC_SWAPPED = 0xd4c3b2a1;

PcapReader::~PcapReader() {
    close();
}

bool PcapReader::open(const std::string& filename) {
    close();
    
    file_.open(filename, std::ios::binary);
    if (!file_.is_open()) {
        std::cerr << "Error: Could not open file: " << filename << std::endl;
        return false;
    }
    
    file_.read(reinterpret_cast<char*>(&global_header_), sizeof(PcapGlobalHeader));
    if (!file_.good()) {
        std::cerr << "Error: Could not read PCAP global header" << std::endl;
        close();
        return false;
    }
    
    if (global_header_.magic_number == PCAP_MAGIC_NATIVE) {
        needs_byte_swap_ = false;
    } else if (global_header_.magic_number == PCAP_MAGIC_SWAPPED) {
        needs_byte_swap_ = true;
        global_header_.version_major = maybeSwap16(global_header_.version_major);
        global_header_.version_minor = maybeSwap16(global_header_.version_minor);
        global_header_.snaplen = maybeSwap32(global_header_.snaplen);
        global_header_.network = maybeSwap32(global_header_.network);
    } else {
        std::cerr << "Error: Invalid PCAP magic number" << std::endl;
        close();
        return false;
    }
    
    last_status_ = ReadStatus::OK;
    return true;
}

void PcapReader::close() {
    if (file_.is_open()) {
        file_.close();
    }
    needs_byte_swap_ = false;
    last_status_ = ReadStatus::NOT_OPEN;
}

bool PcapReader::readNextPacket(uint8_t* buffer, size_t max_len, uint32_t& ts_sec, uint32_t& ts_usec, uint32_t& incl_len) noexcept {
    if (!file_.is_open() || !buffer) {
        last_status_ = ReadStatus::NOT_OPEN;
        return false;
    }

    PcapPacketHeader header{};
    file_.read(reinterpret_cast<char*>(&header), sizeof(PcapPacketHeader));
    if (!file_.good()) {
        last_status_ = classifyFailedRead(file_, true);
        return false;
    }

    if (needs_byte_swap_) {
        header.ts_sec = maybeSwap32(header.ts_sec);
        header.ts_usec = maybeSwap32(header.ts_usec);
        header.incl_len = maybeSwap32(header.incl_len);
        header.orig_len = maybeSwap32(header.orig_len);
    }

    if (header.incl_len > global_header_.snaplen || header.incl_len > max_len) {
        last_status_ = ReadStatus::OVERSIZED;
        return false;
    }

    file_.read(reinterpret_cast<char*>(buffer), header.incl_len);
    if (!file_.good()) {
        last_status_ = classifyFailedRead(file_, false);
        return false;
    }

    ts_sec = header.ts_sec;
    ts_usec = header.ts_usec;
    incl_len = header.incl_len;

    last_status_ = ReadStatus::OK;
    return true;
}

PcapReader::ReadStatus PcapReader::classifyFailedRead(const std::istream& s, bool at_record_boundary) noexcept {
    if (s.bad()) return ReadStatus::IO_ERROR;
    if (s.eof()) {
        return (at_record_boundary && s.gcount() == 0) ? ReadStatus::END_OF_FILE : ReadStatus::TRUNCATED;
    }
    return ReadStatus::IO_ERROR; // failbit without eof/bad: not a clean end either
}

uint16_t PcapReader::maybeSwap16(uint16_t value) noexcept {
    if (!needs_byte_swap_) return value;
    return ((value & 0xFF00) >> 8) | ((value & 0x00FF) << 8);
}

uint32_t PcapReader::maybeSwap32(uint32_t value) noexcept {
    if (!needs_byte_swap_) return value;
    return ((value & 0xFF000000) >> 24) |
           ((value & 0x00FF0000) >> 8)  |
           ((value & 0x0000FF00) << 8)  |
           ((value & 0x000000FF) << 24);
}

} // namespace Aegis
