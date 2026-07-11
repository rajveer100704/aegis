#ifndef SNI_EXTRACTOR_H
#define SNI_EXTRACTOR_H

#include <string_view>
#include <cstdint>
#include <cstddef>

namespace Aegis {

class SNIExtractor {
public:
    // Extract SNI from a TLS Client Hello packet (returns zero-copy string_view)
    [[nodiscard]] static std::string_view extract(const uint8_t* payload, size_t length) noexcept;
    [[nodiscard]] static bool isTLSClientHello(const uint8_t* payload, size_t length) noexcept;

private:
    static constexpr uint8_t CONTENT_TYPE_HANDSHAKE = 0x16;
    static constexpr uint8_t HANDSHAKE_CLIENT_HELLO = 0x01;
    static constexpr uint16_t EXTENSION_SNI = 0x0000;
    static constexpr uint8_t SNI_TYPE_HOSTNAME = 0x00;
    
    [[nodiscard]] static uint16_t readUint16BE(const uint8_t* data) noexcept {
        return (static_cast<uint16_t>(data[0]) << 8) | data[1];
    }
    
    [[nodiscard]] static uint32_t readUint24BE(const uint8_t* data) noexcept {
        return (static_cast<uint32_t>(data[0]) << 16) |
               (static_cast<uint32_t>(data[1]) << 8) |
               data[2];
    }
};

class QUICSNIExtractor {
public:
    // QUIC Initial packets also contain TLS Client Hello (in CRYPTO frames)
    [[nodiscard]] static std::string_view extract(const uint8_t* payload, size_t length) noexcept;
    [[nodiscard]] static bool isQUICInitial(const uint8_t* payload, size_t length) noexcept;
};

class HTTPHostExtractor {
public:
    // Extract Host header from HTTP request (returns zero-copy string_view)
    [[nodiscard]] static std::string_view extract(const uint8_t* payload, size_t length) noexcept;
    [[nodiscard]] static bool isHTTPRequest(const uint8_t* payload, size_t length) noexcept;
};

class DNSExtractor {
public:
    // Extract queried domain from DNS request into out_buf. Returns written length (0 if fail).
    static size_t extractQuery(const uint8_t* payload, size_t length, char* out_buf, size_t out_len) noexcept;
    [[nodiscard]] static bool isDNSQuery(const uint8_t* payload, size_t length) noexcept;
};

} // namespace Aegis

#endif // SNI_EXTRACTOR_H
