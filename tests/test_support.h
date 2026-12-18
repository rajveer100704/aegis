#ifndef AEGIS_TEST_SUPPORT_H
#define AEGIS_TEST_SUPPORT_H

// Deterministic packet / PCAP fixtures shared by the test suite and the
// benchmark. Everything here runs outside the measured regions.

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <random>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace AegisTest {

// ---------------------------------------------------------------- RNG

struct SplitMix64 {
    uint64_t state;
    explicit SplitMix64(uint64_t seed) : state(seed) {}
    uint64_t next() {
        uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }
    uint64_t below(uint64_t n) { return n == 0 ? 0 : next() % n; }
};

inline uint32_t ipv4(uint8_t a, uint8_t b, uint8_t c, uint8_t d) {
    return (uint32_t{a} << 24) | (uint32_t{b} << 16) | (uint32_t{c} << 8) | d;
}

// ---------------------------------------------------------------- frames

namespace Proto {
constexpr uint8_t TCP = 6;
constexpr uint8_t UDP = 17;
}

namespace Flags {
constexpr uint8_t FIN = 0x01, SYN = 0x02, PSH = 0x08, ACK = 0x10;
}

inline void put16(std::vector<uint8_t>& v, size_t off, uint16_t x) {
    v[off] = static_cast<uint8_t>(x >> 8);
    v[off + 1] = static_cast<uint8_t>(x & 0xFF);
}
inline void put32(std::vector<uint8_t>& v, size_t off, uint32_t x) {
    v[off] = static_cast<uint8_t>(x >> 24);
    v[off + 1] = static_cast<uint8_t>(x >> 16);
    v[off + 2] = static_cast<uint8_t>(x >> 8);
    v[off + 3] = static_cast<uint8_t>(x);
}

struct FrameSpec {
    uint32_t src_ip = 0;
    uint32_t dst_ip = 0;
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    uint8_t protocol = Proto::TCP;
    uint8_t tcp_flags = 0;
    uint16_t ip_id = 0;
    std::vector<uint8_t> payload;
};

// Ethernet + IPv4 (20B) + TCP (20B) or UDP (8B) + payload.
inline std::vector<uint8_t> buildFrame(const FrameSpec& f) {
    const size_t l4 = (f.protocol == Proto::TCP) ? 20 : 8;
    std::vector<uint8_t> p(14 + 20 + l4 + f.payload.size(), 0);
    const uint8_t dmac[6] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55};
    const uint8_t smac[6] = {0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB};
    std::memcpy(p.data(), dmac, 6);
    std::memcpy(p.data() + 6, smac, 6);
    put16(p, 12, 0x0800);
    p[14] = 0x45;
    put16(p, 16, static_cast<uint16_t>(20 + l4 + f.payload.size()));
    put16(p, 18, f.ip_id);
    p[22] = 64;
    p[23] = f.protocol;
    put32(p, 26, f.src_ip);
    put32(p, 30, f.dst_ip);
    put16(p, 34, f.src_port);
    put16(p, 36, f.dst_port);
    if (f.protocol == Proto::TCP) {
        p[46] = 0x50; // data offset 5 words
        p[47] = f.tcp_flags;
        put16(p, 48, 0xFFFF);
    } else {
        put16(p, 38, static_cast<uint16_t>(8 + f.payload.size()));
    }
    if (!f.payload.empty()) {
        std::memcpy(p.data() + 14 + 20 + l4, f.payload.data(), f.payload.size());
    }
    return p;
}

inline std::vector<uint8_t> arpFrame() {
    std::vector<uint8_t> p(42, 0);
    std::memset(p.data(), 0xFF, 6);
    put16(p, 12, 0x0806);
    return p;
}

// ---------------------------------------------------------------- payloads

inline std::vector<uint8_t> tlsClientHello(std::string_view sni) {
    std::vector<uint8_t> ext;
    const uint16_t name_len = static_cast<uint16_t>(sni.size());
    // server_name extension
    ext.push_back(0x00); ext.push_back(0x00);
    const uint16_t ext_len = static_cast<uint16_t>(2 + 1 + 2 + name_len);
    ext.push_back(static_cast<uint8_t>(ext_len >> 8)); ext.push_back(static_cast<uint8_t>(ext_len));
    const uint16_t list_len = static_cast<uint16_t>(1 + 2 + name_len);
    ext.push_back(static_cast<uint8_t>(list_len >> 8)); ext.push_back(static_cast<uint8_t>(list_len));
    ext.push_back(0x00);
    ext.push_back(static_cast<uint8_t>(name_len >> 8)); ext.push_back(static_cast<uint8_t>(name_len));
    ext.insert(ext.end(), sni.begin(), sni.end());

    std::vector<uint8_t> body;
    body.push_back(0x03); body.push_back(0x03);          // client_version
    for (int i = 0; i < 32; ++i) body.push_back(static_cast<uint8_t>(i)); // random
    body.push_back(0x00);                                // session id length
    body.push_back(0x00); body.push_back(0x02);          // cipher suites length
    body.push_back(0x13); body.push_back(0x01);
    body.push_back(0x01); body.push_back(0x00);          // compression
    body.push_back(static_cast<uint8_t>(ext.size() >> 8)); body.push_back(static_cast<uint8_t>(ext.size()));
    body.insert(body.end(), ext.begin(), ext.end());

    std::vector<uint8_t> hs;
    hs.push_back(0x01);                                  // ClientHello
    hs.push_back(static_cast<uint8_t>(body.size() >> 16));
    hs.push_back(static_cast<uint8_t>(body.size() >> 8));
    hs.push_back(static_cast<uint8_t>(body.size()));
    hs.insert(hs.end(), body.begin(), body.end());

    std::vector<uint8_t> rec;
    rec.push_back(0x16); rec.push_back(0x03); rec.push_back(0x01);
    rec.push_back(static_cast<uint8_t>(hs.size() >> 8)); rec.push_back(static_cast<uint8_t>(hs.size()));
    rec.insert(rec.end(), hs.begin(), hs.end());
    return rec;
}

inline std::vector<uint8_t> httpGet(std::string_view host) {
    std::string s = "GET /index.html HTTP/1.1\r\nHost: ";
    s.append(host.data(), host.size());
    s += "\r\nUser-Agent: aegis-test\r\nAccept: */*\r\n\r\n";
    return std::vector<uint8_t>(s.begin(), s.end());
}

inline std::vector<uint8_t> dnsQuery(std::string_view name, bool response = false) {
    std::vector<uint8_t> d = {0x12, 0x34, static_cast<uint8_t>(response ? 0x81 : 0x01), 0x00,
                              0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    size_t start = 0;
    while (start <= name.size()) {
        size_t dot = name.find('.', start);
        if (dot == std::string_view::npos) dot = name.size();
        d.push_back(static_cast<uint8_t>(dot - start));
        for (size_t i = start; i < dot; ++i) d.push_back(static_cast<uint8_t>(name[i]));
        start = dot + 1;
    }
    d.push_back(0x00);
    d.push_back(0x00); d.push_back(0x01); // QTYPE A
    d.push_back(0x00); d.push_back(0x01); // QCLASS IN
    return d;
}

inline std::vector<uint8_t> opaqueData(size_t n, uint8_t fill = 'x') {
    return std::vector<uint8_t>(n, fill);
}

// ---------------------------------------------------------------- PCAP I/O

struct PcapRecord {
    uint32_t ts_sec = 0;
    uint32_t ts_usec = 0;
    uint32_t orig_len = 0; // 0 -> data.size()
    std::vector<uint8_t> data;
};

inline void writeLE32(std::ostream& os, uint32_t v) {
    const char b[4] = {static_cast<char>(v), static_cast<char>(v >> 8), static_cast<char>(v >> 16), static_cast<char>(v >> 24)};
    os.write(b, 4);
}
inline void writeLE16(std::ostream& os, uint16_t v) {
    const char b[2] = {static_cast<char>(v), static_cast<char>(v >> 8)};
    os.write(b, 2);
}

inline bool writePcap(const std::string& path, const std::vector<PcapRecord>& records,
                      uint32_t magic = 0xa1b2c3d4, uint32_t snaplen = 65535) {
    std::ofstream os(path, std::ios::binary | std::ios::trunc);
    if (!os) return false;
    writeLE32(os, magic);
    writeLE16(os, 2);
    writeLE16(os, 4);
    writeLE32(os, 0);
    writeLE32(os, 0);
    writeLE32(os, snaplen);
    writeLE32(os, 1);
    for (const auto& r : records) {
        writeLE32(os, r.ts_sec);
        writeLE32(os, r.ts_usec);
        writeLE32(os, static_cast<uint32_t>(r.data.size()));
        writeLE32(os, r.orig_len ? r.orig_len : static_cast<uint32_t>(r.data.size()));
        os.write(reinterpret_cast<const char*>(r.data.data()), static_cast<std::streamsize>(r.data.size()));
    }
    return static_cast<bool>(os);
}

inline uint32_t readLE32(const uint8_t* p) {
    return uint32_t{p[0]} | (uint32_t{p[1]} << 8) | (uint32_t{p[2]} << 16) | (uint32_t{p[3]} << 24);
}

// Reads a little-endian microsecond PCAP. Returns false on malformed input.
inline bool readPcap(const std::string& path, std::vector<PcapRecord>& out) {
    out.clear();
    std::ifstream is(path, std::ios::binary);
    if (!is) return false;
    uint8_t gh[24];
    if (!is.read(reinterpret_cast<char*>(gh), 24)) return false;
    if (readLE32(gh) != 0xa1b2c3d4) return false;
    for (;;) {
        uint8_t ph[16];
        is.read(reinterpret_cast<char*>(ph), 16);
        if (is.gcount() == 0) return true;
        if (is.gcount() != 16) return false;
        PcapRecord r;
        r.ts_sec = readLE32(ph);
        r.ts_usec = readLE32(ph + 4);
        const uint32_t incl = readLE32(ph + 8);
        r.orig_len = readLE32(ph + 12);
        r.data.resize(incl);
        if (incl && !is.read(reinterpret_cast<char*>(r.data.data()), incl)) return false;
        out.push_back(std::move(r));
    }
}

inline std::string tempPath(const std::string& name) {
    namespace fs = std::filesystem;
    fs::path dir = fs::temp_directory_path() / "aegis_test_artifacts";
    std::error_code ec;
    fs::create_directories(dir, ec);
    return (dir / name).string();
}

// Creates and returns a new, empty directory under the test-artifact
// directory, unique to this call: create_directory() succeeds for exactly
// one caller, so concurrent processes (e.g. `ctest -j`) never share it.
inline std::filesystem::path makeUniqueTempDir(const std::string& prefix) {
    namespace fs = std::filesystem;
    const fs::path base = fs::temp_directory_path() / "aegis_test_artifacts";
    std::error_code ec;
    fs::create_directories(base, ec);
    std::random_device rd;
    std::mt19937_64 rng((static_cast<uint64_t>(rd()) << 32) ^ rd() ^
                        static_cast<uint64_t>(std::chrono::steady_clock::now().time_since_epoch().count()));
    for (int attempt = 0; attempt < 64; ++attempt) {
        const fs::path dir = base / (prefix + "_" + std::to_string(rng()));
        if (fs::create_directory(dir, ec) && !ec) return dir;
    }
    throw std::runtime_error("could not create a unique directory under " + base.string());
}

// ---------------------------------------------------------------- corpus

// A deterministic, interleaved multi-flow corpus with known expected
// per-packet outcome under the rule set installed by installCorpusRules().
//
// Identity: every record has a unique ts_sec (its index), so output packets
// can be matched back to input packets; ts_usec carries the flow id.
struct CorpusPacket {
    PcapRecord record;
    bool parse_ok = true;     // false: deliberately malformed frame
    bool expect_drop = false; // only meaningful when parse_ok
    uint32_t flow_id = 0;     // 0 = not part of a tracked flow
};

struct CorpusOptions {
    size_t num_flows = 200;
    size_t data_packets_per_flow = 6;
    bool include_malformed = true;
    bool include_blocked = true;
    uint64_t seed = 42;
};

// Rules referenced by the corpus generator.
//   * client subnet 10.66.0.0/16 blocked (IP rule, source address)
//   * destination port 6666 blocked
//   * "*.blocked.example" wildcard (TLS SNI, HTTP Host and DNS names)
//   * "exact-block.example" exact domain
template <typename RuleSink>
inline void installCorpusRules(RuleSink& rules) {
    rules.blockSubnet("10.66.0.0/16");
    rules.blockPort(6666);
    rules.blockDomain("*.blocked.example");
    rules.blockDomain("exact-block.example");
}

inline std::vector<CorpusPacket> generateCorpus(const CorpusOptions& opt) {
    SplitMix64 rng(opt.seed);
    std::vector<std::vector<CorpusPacket>> flows;
    flows.reserve(opt.num_flows + 1);

    for (size_t f = 0; f < opt.num_flows; ++f) {
        const uint32_t flow_id = static_cast<uint32_t>(f + 1);
        const unsigned kind = static_cast<unsigned>(f % 6);
        const bool blocked = opt.include_blocked && (f % 5 == 2);

        uint32_t client = ipv4(10, 1, static_cast<uint8_t>((f >> 8) & 0xFF), static_cast<uint8_t>(f & 0xFF));
        uint32_t server = ipv4(93, 184, static_cast<uint8_t>(f % 7), static_cast<uint8_t>(1 + f % 250));
        uint16_t cport = static_cast<uint16_t>(20000 + (f % 40000));
        uint16_t sport = 443;
        std::string name = "svc" + std::to_string(f) + (blocked ? ".blocked.example" : ".allowed.example");
        if (f % 7 == 3) {
            // Mixed case exercises case-insensitive wildcard matching.
            std::transform(name.begin(), name.end(), name.begin(),
                           [](char c) { return (c >= 'a' && c <= 'z') ? static_cast<char>(c - 32) : c; });
        }

        std::vector<CorpusPacket> pk;
        auto add = [&](bool c2s, uint8_t proto, uint8_t flags, std::vector<uint8_t> payload, bool drop) {
            FrameSpec s;
            s.src_ip = c2s ? client : server;
            s.dst_ip = c2s ? server : client;
            s.src_port = c2s ? cport : sport;
            s.dst_port = c2s ? sport : cport;
            s.protocol = proto;
            s.tcp_flags = flags;
            s.ip_id = static_cast<uint16_t>(rng.next());
            s.payload = std::move(payload);
            CorpusPacket cp;
            cp.record.data = buildFrame(s);
            cp.expect_drop = drop;
            cp.flow_id = flow_id;
            pk.push_back(std::move(cp));
        };
        auto tcpFlow = [&](std::vector<uint8_t> first_payload, bool drop_from_payload, bool drop_all) {
            add(true, Proto::TCP, Flags::SYN, {}, drop_all);
            add(false, Proto::TCP, Flags::SYN | Flags::ACK, {}, drop_all);
            add(true, Proto::TCP, Flags::ACK, {}, drop_all);
            bool dropping = drop_all;
            if (!first_payload.empty()) {
                dropping = dropping || drop_from_payload;
                add(true, Proto::TCP, Flags::PSH | Flags::ACK, std::move(first_payload), dropping);
            }
            for (size_t i = 0; i < opt.data_packets_per_flow; ++i) {
                add(i % 2 == 1, Proto::TCP, Flags::PSH | Flags::ACK, opaqueData(40 + (i * 37) % 600), dropping);
            }
            add(true, Proto::TCP, Flags::FIN | Flags::ACK, {}, dropping);
            add(false, Proto::TCP, Flags::FIN | Flags::ACK, {}, dropping);
        };

        switch (kind) {
            case 0: // TLS with SNI
                tcpFlow(tlsClientHello(name), blocked, false);
                break;
            case 1: // HTTP with Host
                sport = 80;
                tcpFlow(httpGet(blocked && f % 2 == 0 ? std::string("exact-block.example") : name), blocked, false);
                break;
            case 2: { // DNS query/response
                sport = 53;
                std::vector<uint8_t> q = dnsQuery(name);
                add(true, Proto::UDP, 0, q, blocked);
                add(false, Proto::UDP, 0, dnsQuery(name, true), blocked);
                break;
            }
            case 3: // plain TCP, no classification
                sport = 8080;
                tcpFlow({}, false, false);
                break;
            case 4: // client in blocked subnet: dropped from the first packet
                if (blocked) client = ipv4(10, 66, static_cast<uint8_t>(f & 0xFF), 7);
                tcpFlow(tlsClientHello("svc" + std::to_string(f) + ".allowed.example"), false, blocked);
                break;
            case 5: // blocked destination port
                sport = blocked ? 6666 : 7777;
                tcpFlow({}, false, blocked);
                break;
        }
        flows.push_back(std::move(pk));
    }

    std::vector<CorpusPacket> out;
    // Deterministic interleave that preserves per-flow order.
    std::vector<size_t> pos(flows.size(), 0);
    std::vector<size_t> live;
    for (size_t i = 0; i < flows.size(); ++i) live.push_back(i);
    size_t malformed_kind = 0;
    while (!live.empty()) {
        const size_t pick = rng.below(live.size());
        const size_t fi = live[pick];
        out.push_back(std::move(flows[fi][pos[fi]++]));
        if (pos[fi] == flows[fi].size()) {
            live[pick] = live.back();
            live.pop_back();
        }
        if (opt.include_malformed && out.size() % 97 == 0) {
            CorpusPacket bad;
            bad.flow_id = 0;
            switch (malformed_kind++ % 4) {
                case 0: bad.record.data.assign(10, 0xEE); bad.parse_ok = false; break; // runt
                case 1: { // IPv4 ethertype, wrong IP version
                    FrameSpec s; s.src_ip = 1; s.dst_ip = 2;
                    bad.record.data = buildFrame(s);
                    bad.record.data[14] = 0x65;
                    bad.parse_ok = false;
                    break;
                }
                case 2: { // TCP data offset < 5
                    FrameSpec s; s.src_ip = 3; s.dst_ip = 4;
                    bad.record.data = buildFrame(s);
                    bad.record.data[46] = 0x20;
                    bad.parse_ok = false;
                    break;
                }
                case 3: // non-IP frame: parses, is forwarded untouched
                    bad.record.data = arpFrame();
                    bad.parse_ok = true;
                    break;
            }
            out.push_back(std::move(bad));
        }
    }
    for (size_t i = 0; i < out.size(); ++i) {
        out[i].record.ts_sec = static_cast<uint32_t>(i + 1);
        out[i].record.ts_usec = out[i].flow_id % 1000000u;
    }
    return out;
}

inline std::vector<PcapRecord> corpusRecords(const std::vector<CorpusPacket>& c) {
    std::vector<PcapRecord> r;
    r.reserve(c.size());
    for (const auto& p : c) r.push_back(p.record);
    return r;
}

} // namespace AegisTest

#endif // AEGIS_TEST_SUPPORT_H
