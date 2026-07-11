#ifndef RULE_MANAGER_H
#define RULE_MANAGER_H

#include "types.h"
#include <string>
#include <unordered_set>
#include <unordered_map>
#include <mutex>
#include <optional>
#include <vector>
#include <string_view>
#include <memory>

namespace Aegis {

class RuleManager {
public:
    RuleManager();
    ~RuleManager() = default;

    // Non-copyable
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
    
    // Lock-free RCU-based shouldBlock (highly concurrent, zero lock contention)
    [[nodiscard]] std::optional<BlockReason> shouldBlock(
        uint32_t src_ip,
        uint16_t dst_port,
        AppType app,
        std::string_view domain) const noexcept;
    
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

private:
    struct CIDRRule {
        uint32_t ip = 0;
        uint32_t mask = 0;
        std::string representation;
        
        bool operator==(const CIDRRule& other) const noexcept {
            return ip == other.ip && mask == other.mask;
        }
    };

    struct RuleTable {
        std::unordered_set<uint32_t> blocked_ips;
        std::vector<CIDRRule> blocked_subnets;
        std::unordered_set<AppType> blocked_apps;
        std::unordered_set<uint16_t> blocked_ports;
        std::unordered_set<std::string> blocked_domains;
        std::vector<std::string> domain_patterns; // Wildcard patterns (*.domain.com)
    };

    // RCU pointer containing the active read-only rules table
    std::shared_ptr<RuleTable> active_rules_;
    
    // Serializes writes (reloads/modifications)
    mutable std::mutex write_mutex_;

    // Commit a newly modified table atomically (swapping active_rules_)
    void commitUpdate(std::shared_ptr<RuleTable> new_table) noexcept;
    
    [[nodiscard]] static uint32_t parseIP(std::string_view ip) noexcept;
    [[nodiscard]] static std::string ipToString(uint32_t ip);
    [[nodiscard]] static bool domainMatchesPattern(std::string_view domain, std::string_view pattern) noexcept;
};

} // namespace Aegis

#endif // RULE_MANAGER_H
