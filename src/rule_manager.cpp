#include "rule_manager.h"
#include <algorithm>
#include <fstream>
#include <sstream>

namespace Aegis {

namespace {

constexpr char asciiLower(char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

std::string toLowerAscii(std::string_view s) {
    std::string out(s);
    for (char& c : out) c = asciiLower(c);
    return out;
}

// Case-insensitive (ASCII) equality where `lowered` is already lower-case.
bool iequalsLowered(std::string_view s, std::string_view lowered) noexcept {
    if (s.size() != lowered.size()) return false;
    for (size_t i = 0; i < s.size(); ++i) {
        if (asciiLower(s[i]) != lowered[i]) return false;
    }
    return true;
}

// Strips leading/trailing ASCII whitespace. Numeric rule fields were parsed
// with std::stoi in v1.0, which tolerated surrounding whitespace; padded
// rules must keep loading.
std::string_view trimAscii(std::string_view s) noexcept {
    auto ws = [](char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f'; };
    while (!s.empty() && ws(s.front())) s.remove_prefix(1);
    while (!s.empty() && ws(s.back())) s.remove_suffix(1);
    return s;
}

// Parses a non-empty run of ASCII digits with value <= max_value. Leading
// zeros are accepted (as std::stoi did in v1.0); the bound is checked after
// every digit, so long inputs cannot overflow.
bool parseBoundedUnsigned(std::string_view digits, uint32_t max_value, uint32_t& out) noexcept {
    if (digits.empty()) return false;
    uint32_t value = 0;
    for (char c : digits) {
        if (c < '0' || c > '9') return false;
        value = value * 10 + static_cast<uint32_t>(c - '0');
        if (value > max_value) return false;
    }
    out = value;
    return true;
}

} // namespace

RuleManager::RuleManager() : active_rules_(std::make_shared<const RuleTable>()) {}

void RuleManager::commitUpdate(std::shared_ptr<const RuleTable> new_table) noexcept {
    std::atomic_store(&active_rules_, std::move(new_table));
    // Release: a reader that observes the new version also observes the new
    // table pointer when it subsequently calls snapshot().
    version_.fetch_add(1, std::memory_order_release);
}

uint32_t RuleManager::parseIP(std::string_view ip) noexcept {
    uint32_t result = 0;
    uint32_t octet = 0;
    int shift = 24;

    for (char c : ip) {
        if (c == '.') {
            if (shift >= 0) result |= (octet & 0xFF) << shift;
            shift -= 8;
            octet = 0;
        } else if (c >= '0' && c <= '9') {
            octet = octet * 10 + static_cast<uint32_t>(c - '0');
        }
    }
    if (shift >= 0) result |= (octet & 0xFF) << shift;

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

// ---------------------------------------------------------------- mutations

void RuleManager::blockIP(uint32_t ip) {
    std::lock_guard<std::mutex> lock(write_mutex_);
    auto new_table = std::make_shared<RuleTable>(*active_rules_);
    new_table->blocked_ips.insert(ip);
    commitUpdate(std::move(new_table));
}

void RuleManager::blockIP(std::string_view ip) {
    blockIP(parseIP(ip));
}

void RuleManager::unblockIP(uint32_t ip) {
    std::lock_guard<std::mutex> lock(write_mutex_);
    auto new_table = std::make_shared<RuleTable>(*active_rules_);
    new_table->blocked_ips.erase(ip);
    commitUpdate(std::move(new_table));
}

void RuleManager::unblockIP(std::string_view ip) {
    unblockIP(parseIP(ip));
}

void RuleManager::blockSubnet(std::string_view subnet_cidr) {
    subnet_cidr = trimAscii(subnet_cidr);
    size_t slash = subnet_cidr.find('/');
    if (slash == std::string_view::npos) return;

    std::string_view ip_part = trimAscii(subnet_cidr.substr(0, slash));
    std::string_view mask_part = trimAscii(subnet_cidr.substr(slash + 1));

    uint32_t bits = 0;
    if (!parseBoundedUnsigned(mask_part, 32, bits)) return;

    uint32_t ip = parseIP(ip_part);
    uint32_t mask = (bits == 0) ? 0 : (0xFFFFFFFFu << (32 - bits));

    std::lock_guard<std::mutex> lock(write_mutex_);
    auto new_table = std::make_shared<RuleTable>(*active_rules_);
    CIDRRule rule{ip, mask, std::string(subnet_cidr)};
    if (std::find(new_table->blocked_subnets.begin(), new_table->blocked_subnets.end(), rule) ==
        new_table->blocked_subnets.end()) {
        new_table->blocked_subnets.push_back(std::move(rule));
    }
    commitUpdate(std::move(new_table));
}

void RuleManager::blockApp(AppType app) {
    std::lock_guard<std::mutex> lock(write_mutex_);
    auto new_table = std::make_shared<RuleTable>(*active_rules_);
    new_table->blocked_apps.insert(app);
    commitUpdate(std::move(new_table));
}

void RuleManager::unblockApp(AppType app) {
    std::lock_guard<std::mutex> lock(write_mutex_);
    auto new_table = std::make_shared<RuleTable>(*active_rules_);
    new_table->blocked_apps.erase(app);
    commitUpdate(std::move(new_table));
}

void RuleManager::blockDomain(std::string_view domain) {
    std::lock_guard<std::mutex> lock(write_mutex_);
    auto new_table = std::make_shared<RuleTable>(*active_rules_);
    if (domain.find('*') != std::string_view::npos) {
        new_table->domain_patterns.push_back(DomainPattern{std::string(domain), toLowerAscii(domain)});
    } else {
        auto& v = new_table->blocked_domains;
        auto it = std::lower_bound(v.begin(), v.end(), domain,
                                   [](const std::string& a, std::string_view b) { return std::string_view(a) < b; });
        if (it == v.end() || std::string_view(*it) != domain) {
            v.insert(it, std::string(domain));
        }
    }
    commitUpdate(std::move(new_table));
}

void RuleManager::unblockDomain(std::string_view domain) {
    std::lock_guard<std::mutex> lock(write_mutex_);
    auto new_table = std::make_shared<RuleTable>(*active_rules_);
    if (domain.find('*') != std::string_view::npos) {
        auto& p = new_table->domain_patterns;
        auto it = std::find_if(p.begin(), p.end(),
                               [&](const DomainPattern& dp) { return std::string_view(dp.original) == domain; });
        if (it != p.end()) {
            p.erase(it);
        }
    } else {
        auto& v = new_table->blocked_domains;
        auto it = std::lower_bound(v.begin(), v.end(), domain,
                                   [](const std::string& a, std::string_view b) { return std::string_view(a) < b; });
        if (it != v.end() && std::string_view(*it) == domain) {
            v.erase(it);
        }
    }
    commitUpdate(std::move(new_table));
}

void RuleManager::blockPort(uint16_t port) {
    std::lock_guard<std::mutex> lock(write_mutex_);
    auto new_table = std::make_shared<RuleTable>(*active_rules_);
    new_table->blocked_ports.insert(port);
    commitUpdate(std::move(new_table));
}

void RuleManager::unblockPort(uint16_t port) {
    std::lock_guard<std::mutex> lock(write_mutex_);
    auto new_table = std::make_shared<RuleTable>(*active_rules_);
    new_table->blocked_ports.erase(port);
    commitUpdate(std::move(new_table));
}

void RuleManager::clearAll() {
    std::lock_guard<std::mutex> lock(write_mutex_);
    commitUpdate(std::make_shared<const RuleTable>());
}

// ---------------------------------------------------------------- matching
// Everything below is allocation-free and noexcept.

bool RuleManager::domainMatchesPattern(std::string_view domain, std::string_view lowered_pattern) noexcept {
    if (lowered_pattern.size() >= 2 && lowered_pattern[0] == '*' && lowered_pattern[1] == '.') {
        std::string_view suffix = lowered_pattern.substr(1); // ".example.com"
        if (domain.size() >= suffix.size() &&
            iequalsLowered(domain.substr(domain.size() - suffix.size()), suffix)) {
            return true;
        }
        if (iequalsLowered(domain, lowered_pattern.substr(2))) {
            return true;
        }
    }
    return false;
}

bool RuleManager::ipBlockedIn(const RuleTable& table, uint32_t ip) noexcept {
    if (table.blocked_ips.count(ip) > 0) return true;
    for (const auto& subnet : table.blocked_subnets) {
        if ((ip & subnet.mask) == (subnet.ip & subnet.mask)) {
            return true;
        }
    }
    return false;
}

bool RuleManager::domainBlockedIn(const RuleTable& table, std::string_view domain) noexcept {
    const auto& v = table.blocked_domains;
    auto it = std::lower_bound(v.begin(), v.end(), domain,
                               [](const std::string& a, std::string_view b) { return std::string_view(a) < b; });
    if (it != v.end() && std::string_view(*it) == domain) {
        return true;
    }
    for (const auto& pattern : table.domain_patterns) {
        if (domainMatchesPattern(domain, pattern.lowered)) {
            return true;
        }
    }
    return false;
}

std::optional<RuleManager::BlockReason::Type> RuleManager::evaluate(
    const RuleTable& table, uint32_t src_ip, uint16_t dst_port,
    AppType app, std::string_view domain) noexcept {
    // Order matches the original shouldBlock(): IP, PORT, APP, DOMAIN.
    if (ipBlockedIn(table, src_ip)) return BlockReason::Type::IP;
    if (table.blocked_ports.count(dst_port) > 0) return BlockReason::Type::PORT;
    if (table.blocked_apps.count(app) > 0) return BlockReason::Type::APP;
    if (!domain.empty() && domainBlockedIn(table, domain)) return BlockReason::Type::DOMAIN_NAME;
    return std::nullopt;
}

bool RuleManager::isIPBlocked(uint32_t ip) const noexcept {
    return ipBlockedIn(*snapshot(), ip);
}

bool RuleManager::isAppBlocked(AppType app) const noexcept {
    return snapshot()->blocked_apps.count(app) > 0;
}

bool RuleManager::isDomainBlocked(std::string_view domain) const noexcept {
    return domainBlockedIn(*snapshot(), domain);
}

bool RuleManager::isPortBlocked(uint16_t port) const noexcept {
    return snapshot()->blocked_ports.count(port) > 0;
}

std::optional<RuleManager::BlockReason::Type> RuleManager::checkBlock(
    uint32_t src_ip, uint16_t dst_port, AppType app, std::string_view domain) const noexcept {
    auto table = snapshot(); // one snapshot for all four checks
    return evaluate(*table, src_ip, dst_port, app, domain);
}

std::optional<RuleManager::BlockReason> RuleManager::shouldBlock(
    uint32_t src_ip, uint16_t dst_port, AppType app, std::string_view domain) const {
    auto type = checkBlock(src_ip, dst_port, app, domain);
    if (!type) return std::nullopt;
    switch (*type) {
        case BlockReason::Type::IP:          return BlockReason{*type, ipToString(src_ip)};
        case BlockReason::Type::PORT:        return BlockReason{*type, std::to_string(dst_port)};
        case BlockReason::Type::APP:         return BlockReason{*type, appTypeToString(app)};
        case BlockReason::Type::DOMAIN_NAME: return BlockReason{*type, std::string(domain)};
    }
    return std::nullopt;
}

std::optional<RuleManager::BlockReason::Type> RuleReader::check(
    uint32_t src_ip, uint16_t dst_port, AppType app, std::string_view domain) noexcept {
    const uint64_t v = manager_->version_.load(std::memory_order_acquire);
    if (v != cached_version_ || !cached_) {
        cached_ = manager_->snapshot();
        cached_version_ = v;
    }
    return RuleManager::evaluate(*cached_, src_ip, dst_port, app, domain);
}

// ---------------------------------------------------------------- reporting / persistence

std::vector<std::string> RuleManager::getBlockedIPs() const {
    auto active = snapshot();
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

std::vector<AppType> RuleManager::getBlockedApps() const {
    auto active = snapshot();
    return std::vector<AppType>(active->blocked_apps.begin(), active->blocked_apps.end());
}

std::vector<std::string> RuleManager::getBlockedDomains() const {
    auto active = snapshot();
    std::vector<std::string> result(active->blocked_domains.begin(), active->blocked_domains.end());
    for (const auto& p : active->domain_patterns) {
        result.push_back(p.original);
    }
    return result;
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
        auto active = snapshot();
        for (uint16_t port : active->blocked_ports) {
            file << port << "\n";
        }
    }

    file.close();
    return !file.fail();
}

bool RuleManager::loadRules(const std::string& filename) {
    std::ifstream file(filename);
    if (!file.is_open()) return false;

    std::string line;
    std::string current_section;

    while (std::getline(file, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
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
            // Reject malformed ports instead of throwing out of loadRules().
            uint32_t port = 0;
            if (parseBoundedUnsigned(trimAscii(line), 0xFFFF, port)) {
                blockPort(static_cast<uint16_t>(port));
            }
        }
    }

    return true;
}

RuleManager::RuleStats RuleManager::getStats() const {
    auto active = snapshot();
    RuleStats stats;
    stats.blocked_ips = active->blocked_ips.size() + active->blocked_subnets.size();
    stats.blocked_apps = active->blocked_apps.size();
    stats.blocked_domains = active->blocked_domains.size() + active->domain_patterns.size();
    stats.blocked_ports = active->blocked_ports.size();
    return stats;
}

} // namespace Aegis
