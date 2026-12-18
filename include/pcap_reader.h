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
    // Why the last readNextPacket() returned false.
    enum class ReadStatus {
        OK,            // a packet was read
        END_OF_FILE,   // clean end: no bytes after the previous record
        TRUNCATED,     // partial record header or body (corrupt/truncated file)
        OVERSIZED,     // record larger than snaplen or the caller's buffer
        NOT_OPEN,
        IO_ERROR       // the stream reported an I/O error (badbit)
    };

    // Classifies a read of `requested` bytes from `s` that did not succeed.
    // END_OF_FILE only for a clean end at a record boundary: zero bytes read,
    // eofbit set and no badbit. A stream error is IO_ERROR even if no byte was
    // read; a short read that hit end of file is TRUNCATED.
    static ReadStatus classifyFailedRead(const std::istream& s, bool at_record_boundary) noexcept;

    PcapReader() = default;
    ~PcapReader();

    PcapReader(const PcapReader&) = delete;
    PcapReader& operator=(const PcapReader&) = delete;

    bool open(const std::string& filename);
    void close();
    
    // Reads directly into pre-allocated memory to avoid heap copies.
    // Returns false at end of file or on error; see lastStatus().
    bool readNextPacket(uint8_t* buffer, size_t max_len, uint32_t& ts_sec, uint32_t& ts_usec, uint32_t& incl_len) noexcept;

    [[nodiscard]] ReadStatus lastStatus() const noexcept { return last_status_; }
    
    [[nodiscard]] const PcapGlobalHeader& getGlobalHeader() const noexcept { return global_header_; }
    [[nodiscard]] bool isOpen() const noexcept { return file_.is_open(); }
    [[nodiscard]] bool needsByteSwap() const noexcept { return needs_byte_swap_; }

private:
    std::ifstream file_;
    PcapGlobalHeader global_header_{};
    bool needs_byte_swap_ = false;
    ReadStatus last_status_ = ReadStatus::NOT_OPEN;
    
    [[nodiscard]] uint16_t maybeSwap16(uint16_t value) noexcept;
    [[nodiscard]] uint32_t maybeSwap32(uint32_t value) noexcept;
};

} // namespace Aegis

#endif // PCAP_READER_H
