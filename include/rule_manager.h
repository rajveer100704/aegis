#ifndef RULE_MANAGER_H
#define RULE_MANAGER_H

#include "types.h"
#include <atomic>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace Aegis {

class RuleReader;

// ============================================================================
// RuleManager
//
// Copy-on-write rule store. Every mutation copies the active RuleTable under
// write_mutex_, modifies the copy and publishes it. Readers never block
// writers for longer than one shared_ptr load.
//
// Publication uses the C++17 std::atomic_load/atomic_store overloads for
// shared_ptr. NOTE: these are NOT lock-free on mainstream standard libraries
// (libstdc++ and MSVC guard them with an internal spinlock/mutex pool).
// Packet workers therefore do not call them per packet: they use a
// RuleReader, which keeps a private snapshot and only re-loads it when the
// manager's version counter changes. In steady state (no rule updates) a
// worker's rule check performs one acquire load, no read-modify-write, no
// lock and no heap allocation.
//
// MATCH SEMANTICS (unchanged from v1.0.0)
//   * IP rules match the packet's SOURCE address (exact /32 or CIDR).
//   * Port rules match the destination port.
//   * App rules match the connection's classified AppType.
//   * Exact domain rules are case-sensitive byte comparisons.
//   * Wildcard rules of the form "*.example.com" match, case-insensitively
//     (ASCII), any domain ending in ".example.com" as well as
//     "example.com" itself. Other patterns containing '*' never match.
// ============================================================================
class RuleManager {
public:
    RuleManager();
    ~RuleManager() = default;

    RuleManager(const RuleManager&) = delete;
    RuleManager& operator=(const RuleManager&) = delete;

    // ========== IP and Subnet Blocking ==========
    void blockIP(uint32_t ip);
    void blockIP(std::string_view ip);
    void unblockIP(uint32_t ip);
    void unblockIP(std::string_view ip);

    // Block a subnet in CIDR format (e.g. "192.168.1.0/24")
    void blockSubnet(std::string_view subnet_cidr);

    [[nodiscard]] bool isIPBlocked(uint32_t ip) const noexcept;
    [[nodiscard]] std::vector<std::string> getBlockedIPs() const;

    // ========== Application Blocking ==========
    void blockApp(AppType app);
    void unblockApp(AppType app);
    [[nodiscard]] bool isAppBlocked(AppType app) const noexcept;
    [[nodiscard]] std::vector<AppType> getBlockedApps() const;

    // ========== Domain Blocking ==========
    void blockDomain(std::string_view domain);
    void unblockDomain(std::string_view domain);
    [[nodiscard]] bool isDomainBlocked(std::string_view domain) const noexcept;
    [[nodiscard]] std::vector<std::string> getBlockedDomains() const;

    // ========== Port Blocking ==========
    void blockPort(uint16_t port);
    void unblockPort(uint16_t port);
    [[nodiscard]] bool isPortBlocked(uint16_t port) const noexcept;

    // ========== Combined Check ==========
    struct BlockReason {
        enum class Type { IP, APP, DOMAIN_NAME, PORT };
        Type type;
        std::string detail;
    };

    // Allocation-free check returning only the matching rule category.
    [[nodiscard]] std::optional<BlockReason::Type> checkBlock(
        uint32_t src_ip,
        uint16_t dst_port,
        AppType app,
        std::string_view domain) const noexcept;

    // Diagnostic variant: also renders a human-readable detail string, which
    // allocates when a rule matches. Not used on the packet hot path.
    [[nodiscard]] std::optional<BlockReason> shouldBlock(
        uint32_t src_ip,
        uint16_t dst_port,
        AppType app,
        std::string_view domain) const;

    // ========== Rule Persistence ==========
    bool saveRules(const std::string& filename) const;
    bool loadRules(const std::string& filename);
    void clearAll();

    struct RuleStats {
        size_t blocked_ips;
        size_t blocked_apps;
        size_t blocked_domains;
        size_t blocked_ports;
    };

    [[nodiscard]] RuleStats getStats() const;

    // Incremented after every published rule change.
    [[nodiscard]] uint64_t version() const noexcept { return version_.load(std::memory_order_acquire); }

private:
    friend class RuleReader;

    struct CIDRRule {
        uint32_t ip = 0;
        uint32_t mask = 0;
        std::string representation;

        bool operator==(const CIDRRule& other) const noexcept {
            return ip == other.ip && mask == other.mask;
        }
    };

    struct DomainPattern {
        std::string original; // as supplied, e.g. "*.Example.com"
        std::string lowered;  // ASCII-lowercased copy used for matching
    };

    struct RuleTable {
        std::unordered_set<uint32_t> blocked_ips;
        std::vector<CIDRRule> blocked_subnets;
        std::unordered_set<AppType> blocked_apps;
        std::unordered_set<uint16_t> blocked_ports;
        // Sorted, unique. Looked up by binary search with std::string_view so
        // no temporary std::string is built (C++17 unordered containers lack
        // heterogeneous lookup).
        std::vector<std::string> blocked_domains;
        std::vector<DomainPattern> domain_patterns; // Wildcard patterns (*.domain.com)
    };

    std::shared_ptr<const RuleTable> active_rules_;
    std::atomic<uint64_t> version_{0};

    // Serializes writers (reloads/modifications).
    mutable std::mutex write_mutex_;

    [[nodiscard]] std::shared_ptr<const RuleTable> snapshot() const noexcept {
        return std::atomic_load(&active_rules_);
    }

    // Must be called with write_mutex_ held.
    void commitUpdate(std::shared_ptr<const RuleTable> new_table) noexcept;

    [[nodiscard]] static std::optional<BlockReason::Type> evaluate(
        const RuleTable& table, uint32_t src_ip, uint16_t dst_port,
        AppType app, std::string_view domain) noexcept;
    [[nodiscard]] static bool ipBlockedIn(const RuleTable& table, uint32_t ip) noexcept;
    [[nodiscard]] static bool domainBlockedIn(const RuleTable& table, std::string_view domain) noexcept;

    [[nodiscard]] static uint32_t parseIP(std::string_view ip) noexcept;
    [[nodiscard]] static std::string ipToString(uint32_t ip);
    [[nodiscard]] static bool domainMatchesPattern(std::string_view domain, std::string_view lowered_pattern) noexcept;
};

// ============================================================================
// RuleReader
//
// Per-thread cached view of a RuleManager. Not thread-safe itself: each
// worker owns one. check() re-reads the shared snapshot only when the
// manager's version has changed, so steady-state checks perform no locked or
// read-modify-write operations and no allocations. A refresh copies a
// shared_ptr (no allocation) and may free the previous table on the calling
// thread if this reader held the last reference.
//
// Rule changes become visible to a worker at its next check() after the
// version increment; packets already classified keep their sticky DROP
// decision (see ConnectionTracker::blockConnection).
// ============================================================================
class RuleReader {
public:
    explicit RuleReader(const RuleManager* manager) noexcept : manager_(manager) {}

    [[nodiscard]] std::optional<RuleManager::BlockReason::Type> check(
        uint32_t src_ip, uint16_t dst_port, AppType app, std::string_view domain) noexcept;

private:
    const RuleManager* manager_;
    std::shared_ptr<const RuleManager::RuleTable> cached_;
    uint64_t cached_version_ = ~uint64_t{0};
};

} // namespace Aegis

#endif // RULE_MANAGER_H
