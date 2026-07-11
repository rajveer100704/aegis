#include "rule_manager.h"
#include <sstream>
#include <iostream>
#include <algorithm>
#include <fstream>

namespace Aegis {

RuleManager::RuleManager() {
    active_rules_ = std::make_shared<RuleTable>();
}

void RuleManager::commitUpdate(std::shared_ptr<RuleTable> new_table) noexcept {
    std::atomic_store(&active_rules_, std::move(new_table));
}

uint32_t RuleManager::parseIP(std::string_view ip) noexcept {
    uint32_t result = 0;
    int octet = 0;
    int shift = 24;
    
    for (char c : ip) {
        if (c == '.') {
            result |= (octet << shift);
            shift -= 8;
            octet = 0;
        } else if (c >= '0' && c <= '9') {
            octet = octet * 10 + (c - '0');
        }
    }
    result |= (octet << shift);
    
    return result;
}

std::string RuleManager::ipToString(uint32_t ip) {
    std::ostringstream ss;
    ss << ((ip >> 24) & 0xFF) << "."
       << ((ip >> 16) & 0xFF) << "."
       << ((ip >> 8) & 0xFF) << "."
       << (ip & 0xFF);
    return ss.str();
}

void RuleManager::blockIP(uint32_t ip) {
    std::lock_guard<std::mutex> lock(write_mutex_);
    auto new_table = std::make_shared<RuleTable>(*active_rules_);
    new_table->blocked_ips.insert(ip);
    commitUpdate(new_table);
}

void RuleManager::blockIP(std::string_view ip) {
    blockIP(parseIP(ip));
}

void RuleManager::unblockIP(uint32_t ip) {
    std::lock_guard<std::mutex> lock(write_mutex_);
    auto new_table = std::make_shared<RuleTable>(*active_rules_);
    new_table->blocked_ips.erase(ip);
    commitUpdate(new_table);
}

void RuleManager::unblockIP(std::string_view ip) {
    unblockIP(parseIP(ip));
}

void RuleManager::blockSubnet(std::string_view subnet_cidr) {
    std::lock_guard<std::mutex> lock(write_mutex_);
    size_t slash = subnet_cidr.find('/');
    if (slash == std::string_view::npos) return;
    
    std::string_view ip_part = subnet_cidr.substr(0, slash);
    std::string_view mask_part = subnet_cidr.substr(slash + 1);
    
    uint32_t ip = parseIP(ip_part);
    int bits = 0;
    try {
        bits = std::stoi(std::string(mask_part));
    } catch (...) {
        return;
    }
    if (bits < 0 || bits > 32) return;
    
    uint32_t mask = (bits == 0) ? 0 : (0xFFFFFFFF << (32 - bits));
    
    auto new_table = std::make_shared<RuleTable>(*active_rules_);
    CIDRRule rule{ip, mask, std::string(subnet_cidr)};
    if (std::find(new_table->blocked_subnets.begin(), new_table->blocked_subnets.end(), rule) == new_table->blocked_subnets.end()) {
        new_table->blocked_subnets.push_back(rule);
    }
    commitUpdate(new_table);
}

bool RuleManager::isIPBlocked(uint32_t ip) const noexcept {
    auto active = std::atomic_load(&active_rules_);
    
    // Check exact IP
    if (active->blocked_ips.count(ip) > 0) return true;
    
    // Check subnets
    for (const auto& subnet : active->blocked_subnets) {
        if ((ip & subnet.mask) == (subnet.ip & subnet.mask)) {
            return true;
        }
    }
    return false;
}

std::vector<std::string> RuleManager::getBlockedIPs() const {
    auto active = std::atomic_load(&active_rules_);
    std::vector<std::string> result;
    result.reserve(active->blocked_ips.size() + active->blocked_subnets.size());
    for (uint32_t ip : active->blocked_ips) {
        result.push_back(ipToString(ip));
    }
    for (const auto& sub : active->blocked_subnets) {
        result.push_back(sub.representation);
    }
    return result;
}

void RuleManager::blockApp(AppType app) {
    std::lock_guard<std::mutex> lock(write_mutex_);
    auto new_table = std::make_shared<RuleTable>(*active_rules_);
    new_table->blocked_apps.insert(app);
    commitUpdate(new_table);
}

void RuleManager::unblockApp(AppType app) {
    std::lock_guard<std::mutex> lock(write_mutex_);
    auto new_table = std::make_shared<RuleTable>(*active_rules_);
    new_table->blocked_apps.erase(app);
    commitUpdate(new_table);
}

bool RuleManager::isAppBlocked(AppType app) const noexcept {
    auto active = std::atomic_load(&active_rules_);
    return active->blocked_apps.count(app) > 0;
}

std::vector<AppType> RuleManager::getBlockedApps() const {
    auto active = std::atomic_load(&active_rules_);
    return std::vector<AppType>(active->blocked_apps.begin(), active->blocked_apps.end());
}

void RuleManager::blockDomain(std::string_view domain) {
    std::lock_guard<std::mutex> lock(write_mutex_);
    auto new_table = std::make_shared<RuleTable>(*active_rules_);
    std::string dom(domain);
    if (dom.find('*') != std::string::npos) {
        new_table->domain_patterns.push_back(dom);
    } else {
        new_table->blocked_domains.insert(dom);
    }
    commitUpdate(new_table);
}

void RuleManager::unblockDomain(std::string_view domain) {
    std::lock_guard<std::mutex> lock(write_mutex_);
    auto new_table = std::make_shared<RuleTable>(*active_rules_);
    std::string dom(domain);
    if (dom.find('*') != std::string::npos) {
        auto it = std::find(new_table->domain_patterns.begin(), new_table->domain_patterns.end(), dom);
        if (it != new_table->domain_patterns.end()) {
            new_table->domain_patterns.erase(it);
        }
    } else {
        new_table->blocked_domains.erase(dom);
    }
    commitUpdate(new_table);
}

bool RuleManager::domainMatchesPattern(std::string_view domain, std::string_view pattern) noexcept {
    if (pattern.size() >= 2 && pattern[0] == '*' && pattern[1] == '.') {
        std::string_view suffix = pattern.substr(1);
        if (domain.size() >= suffix.size() &&
            domain.compare(domain.size() - suffix.size(), suffix.size(), suffix) == 0) {
            return true;
        }
        if (domain == pattern.substr(2)) {
            return true;
        }
    }
    return false;
}

bool RuleManager::isDomainBlocked(std::string_view domain) const noexcept {
    auto active = std::atomic_load(&active_rules_);
    std::string dom(domain);
    if (active->blocked_domains.count(dom) > 0) {
        return true;
    }
    
    std::string lower_domain = dom;
    std::transform(lower_domain.begin(), lower_domain.end(), lower_domain.begin(),
                   [](unsigned char c) -> char { return static_cast<char>(std::tolower(c)); });
    
    for (const auto& pattern : active->domain_patterns) {
        std::string lower_pattern = pattern;
        std::transform(lower_pattern.begin(), lower_pattern.end(), lower_pattern.begin(),
                       [](unsigned char c) -> char { return static_cast<char>(std::tolower(c)); });
        
        if (domainMatchesPattern(lower_domain, lower_pattern)) {
            return true;
        }
    }
    return false;
}

std::vector<std::string> RuleManager::getBlockedDomains() const {
    auto active = std::atomic_load(&active_rules_);
    std::vector<std::string> result(active->blocked_domains.begin(), active->blocked_domains.end());
    result.insert(result.end(), active->domain_patterns.begin(), active->domain_patterns.end());
    return result;
}

void RuleManager::blockPort(uint16_t port) {
    std::lock_guard<std::mutex> lock(write_mutex_);
    auto new_table = std::make_shared<RuleTable>(*active_rules_);
    new_table->blocked_ports.insert(port);
    commitUpdate(new_table);
}

void RuleManager::unblockPort(uint16_t port) {
    std::lock_guard<std::mutex> lock(write_mutex_);
    auto new_table = std::make_shared<RuleTable>(*active_rules_);
    new_table->blocked_ports.erase(port);
    commitUpdate(new_table);
}

bool RuleManager::isPortBlocked(uint16_t port) const noexcept {
    auto active = std::atomic_load(&active_rules_);
    return active->blocked_ports.count(port) > 0;
}

std::optional<RuleManager::BlockReason> RuleManager::shouldBlock(
    uint32_t src_ip,
    uint16_t dst_port,
    AppType app,
    std::string_view domain) const noexcept {
    
    if (isIPBlocked(src_ip)) {
        return BlockReason{BlockReason::Type::IP, ipToString(src_ip)};
    }
    
    if (isPortBlocked(dst_port)) {
        return BlockReason{BlockReason::Type::PORT, std::to_string(dst_port)};
    }
    
    if (isAppBlocked(app)) {
        return BlockReason{BlockReason::Type::APP, appTypeToString(app)};
    }
    
    if (!domain.empty() && isDomainBlocked(domain)) {
        return BlockReason{BlockReason::Type::DOMAIN_NAME, std::string(domain)};
    }
    
    return std::nullopt;
}

bool RuleManager::saveRules(const std::string& filename) const {
    std::ofstream file(filename);
    if (!file.is_open()) return false;
    
    file << "[BLOCKED_IPS]\n";
    for (const auto& ip : getBlockedIPs()) {
        file << ip << "\n";
    }
    
    file << "\n[BLOCKED_APPS]\n";
    for (const auto& app : getBlockedApps()) {
        file << appTypeToString(app) << "\n";
    }
    
    file << "\n[BLOCKED_DOMAINS]\n";
    for (const auto& domain : getBlockedDomains()) {
        file << domain << "\n";
    }
    
    file << "\n[BLOCKED_PORTS]\n";
    {
        auto active = std::atomic_load(&active_rules_);
        for (uint16_t port : active->blocked_ports) {
            file << port << "\n";
        }
    }
    
    file.close();
    return true;
}

bool RuleManager::loadRules(const std::string& filename) {
    std::ifstream file(filename);
    if (!file.is_open()) return false;
    
    std::string line;
    std::string current_section;
    
    while (std::getline(file, line)) {
        if (line.empty()) continue;
        if (line[0] == '[') {
            current_section = line;
            continue;
        }
        
        if (current_section == "[BLOCKED_IPS]") {
            if (line.find('/') != std::string::npos) {
                blockSubnet(line);
            } else {
                blockIP(line);
            }
        } else if (current_section == "[BLOCKED_APPS]") {
            for (int i = 0; i < static_cast<int>(AppType::APP_COUNT); i++) {
                if (appTypeToString(static_cast<AppType>(i)) == line) {
                    blockApp(static_cast<AppType>(i));
                    break;
                }
            }
        } else if (current_section == "[BLOCKED_DOMAINS]") {
            blockDomain(line);
        } else if (current_section == "[BLOCKED_PORTS]") {
            blockPort(static_cast<uint16_t>(std::stoi(line)));
        }
    }
    
    file.close();
    return true;
}

void RuleManager::clearAll() {
    std::lock_guard<std::mutex> lock(write_mutex_);
    auto new_table = std::make_shared<RuleTable>();
    commitUpdate(new_table);
}

RuleManager::RuleStats RuleManager::getStats() const {
    auto active = std::atomic_load(&active_rules_);
    RuleStats stats;
    stats.blocked_ips = active->blocked_ips.size() + active->blocked_subnets.size();
    stats.blocked_apps = active->blocked_apps.size();
    stats.blocked_domains = active->blocked_domains.size() + active->domain_patterns.size();
    stats.blocked_ports = active->blocked_ports.size();
    return stats;
}

} // namespace Aegis
