#ifndef PCAP_READER_H
#define PCAP_READER_H

#include <cstdint>
#include <string>
#include <fstream>

namespace Aegis {

struct PcapGlobalHeader {
    uint32_t magic_number;
    uint16_t version_major;
    uint16_t version_minor;
    int32_t  thiszone;
    uint32_t sigfigs;
    uint32_t snaplen;
    uint32_t network;
};

struct PcapPacketHeader {
    uint32_t ts_sec;
    uint32_t ts_usec;
    uint32_t incl_len;
    uint32_t orig_len;
};

class PcapReader {
public:
    PcapReader() = default;
    ~PcapReader();

    PcapReader(const PcapReader&) = delete;
    PcapReader& operator=(const PcapReader&) = delete;

    bool open(const std::string& filename);
    void close();
    
    // Reads directly into pre-allocated memory to avoid heap copies
    bool readNextPacket(uint8_t* buffer, size_t max_len, uint32_t& ts_sec, uint32_t& ts_usec, uint32_t& incl_len) noexcept;
    
    [[nodiscard]] const PcapGlobalHeader& getGlobalHeader() const noexcept { return global_header_; }
    [[nodiscard]] bool isOpen() const noexcept { return file_.is_open(); }
    [[nodiscard]] bool needsByteSwap() const noexcept { return needs_byte_swap_; }

private:
    std::ifstream file_;
    PcapGlobalHeader global_header_{};
    bool needs_byte_swap_ = false;
    
    [[nodiscard]] uint16_t maybeSwap16(uint16_t value) noexcept;
    [[nodiscard]] uint32_t maybeSwap32(uint32_t value) noexcept;
};

} // namespace Aegis

#endif // PCAP_READER_H
