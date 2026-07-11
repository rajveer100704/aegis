#include "types.h"
#include <sstream>
#include <iomanip>
#include <algorithm>
#include <cctype>

namespace Aegis {

std::string FiveTuple::toString() const {
    std::ostringstream ss;
    
    auto formatIP = [](uint32_t ip) {
        std::ostringstream s;
        s << ((ip >> 0) & 0xFF) << "."
          << ((ip >> 8) & 0xFF) << "."
          << ((ip >> 16) & 0xFF) << "."
          << ((ip >> 24) & 0xFF);
        return s.str();
    };
    
    ss << formatIP(src_ip) << ":" << src_port
       << " -> "
       << formatIP(dst_ip) << ":" << dst_port
       << " (" << (protocol == 6 ? "TCP" : protocol == 17 ? "UDP" : "?") << ")";
    
    return ss.str();
}

std::string appTypeToString(AppType type) {
    switch (type) {
        case AppType::UNKNOWN:    return "Unknown";
        case AppType::HTTP:       return "HTTP";
        case AppType::HTTPS:      return "HTTPS";
        case AppType::DNS:        return "DNS";
        case AppType::TLS:        return "TLS";
        case AppType::QUIC:       return "QUIC";
        case AppType::GOOGLE:     return "Google";
        case AppType::FACEBOOK:   return "Facebook";
        case AppType::YOUTUBE:    return "YouTube";
        case AppType::TWITTER:    return "Twitter/X";
        case AppType::INSTAGRAM:  return "Instagram";
        case AppType::NETFLIX:    return "Netflix";
        case AppType::AMAZON:     return "Amazon";
        case AppType::MICROSOFT:  return "Microsoft";
        case AppType::APPLE:      return "Apple";
        case AppType::WHATSAPP:   return "WhatsApp";
        case AppType::TELEGRAM:   return "Telegram";
        case AppType::TIKTOK:     return "TikTok";
        case AppType::SPOTIFY:    return "Spotify";
        case AppType::ZOOM:       return "Zoom";
        case AppType::DISCORD:    return "Discord";
        case AppType::GITHUB:     return "GitHub";
        case AppType::CLOUDFLARE: return "Cloudflare";
        default:                  return "Unknown";
    }
}

AppType sniToAppType(std::string_view sni) noexcept {
    if (sni.empty()) return AppType::UNKNOWN;
    
    // Convert to lowercase on a stack-allocated buffer (no heap allocation)
    char lower_sni[128] = {0};
    size_t len = std::min(sni.length(), sizeof(lower_sni) - 1);
    for (size_t i = 0; i < len; ++i) {
        lower_sni[i] = static_cast<char>(std::tolower(static_cast<unsigned char>(sni[i])));
    }
    std::string_view view(lower_sni, len);
    
    // Check for Google
    if (view.find("google") != std::string_view::npos ||
        view.find("gstatic") != std::string_view::npos ||
        view.find("googleapis") != std::string_view::npos ||
        view.find("ggpht") != std::string_view::npos ||
        view.find("gvt1") != std::string_view::npos) {
        return AppType::GOOGLE;
    }
    
    // Check for YouTube
    if (view.find("youtube") != std::string_view::npos ||
        view.find("ytimg") != std::string_view::npos ||
        view.find("youtu.be") != std::string_view::npos ||
        view.find("yt3.ggpht") != std::string_view::npos) {
        return AppType::YOUTUBE;
    }
    
    // Check for Facebook
    if (view.find("facebook") != std::string_view::npos ||
        view.find("fbcdn") != std::string_view::npos ||
        view.find("fb.com") != std::string_view::npos ||
        view.find("fbsbx") != std::string_view::npos ||
        view.find("meta.com") != std::string_view::npos) {
        return AppType::FACEBOOK;
    }
    
    // Check for Instagram
    if (view.find("instagram") != std::string_view::npos ||
        view.find("cdninstagram") != std::string_view::npos) {
        return AppType::INSTAGRAM;
    }
    
    // Check for WhatsApp
    if (view.find("whatsapp") != std::string_view::npos ||
        view.find("wa.me") != std::string_view::npos) {
        return AppType::WHATSAPP;
    }
    
    // Check for Twitter/X
    if (view.find("twitter") != std::string_view::npos ||
        view.find("twimg") != std::string_view::npos ||
        view.find("x.com") != std::string_view::npos ||
        view.find("t.co") != std::string_view::npos) {
        return AppType::TWITTER;
    }
    
    // Check for Netflix
    if (view.find("netflix") != std::string_view::npos ||
        view.find("nflxvideo") != std::string_view::npos ||
        view.find("nflximg") != std::string_view::npos) {
        return AppType::NETFLIX;
    }
    
    // Check for Amazon
    if (view.find("amazon") != std::string_view::npos ||
        view.find("amazonaws") != std::string_view::npos ||
        view.find("cloudfront") != std::string_view::npos ||
        view.find("aws") != std::string_view::npos) {
        return AppType::AMAZON;
    }
    
    // Check for Microsoft
    if (view.find("microsoft") != std::string_view::npos ||
        view.find("msn.com") != std::string_view::npos ||
        view.find("office") != std::string_view::npos ||
        view.find("azure") != std::string_view::npos ||
        view.find("live.com") != std::string_view::npos ||
        view.find("outlook") != std::string_view::npos ||
        view.find("bing") != std::string_view::npos) {
        return AppType::MICROSOFT;
    }
    
    // Check for Apple
    if (view.find("apple") != std::string_view::npos ||
        view.find("icloud") != std::string_view::npos ||
        view.find("mzstatic") != std::string_view::npos ||
        view.find("itunes") != std::string_view::npos) {
        return AppType::APPLE;
    }
    
    // Check for Telegram
    if (view.find("telegram") != std::string_view::npos ||
        view.find("t.me") != std::string_view::npos) {
        return AppType::TELEGRAM;
    }
    
    // Check for TikTok
    if (view.find("tiktok") != std::string_view::npos ||
        view.find("tiktokcdn") != std::string_view::npos ||
        view.find("musical.ly") != std::string_view::npos ||
        view.find("bytedance") != std::string_view::npos) {
        return AppType::TIKTOK;
    }
    
    // Check for Spotify
    if (view.find("spotify") != std::string_view::npos ||
        view.find("scdn.co") != std::string_view::npos) {
        return AppType::SPOTIFY;
    }
    
    // Check for Zoom
    if (view.find("zoom") != std::string_view::npos) {
        return AppType::ZOOM;
    }
    
    // Check for Discord
    if (view.find("discord") != std::string_view::npos ||
        view.find("discordapp") != std::string_view::npos) {
        return AppType::DISCORD;
    }
    
    // Check for GitHub
    if (view.find("github") != std::string_view::npos ||
        view.find("githubusercontent") != std::string_view::npos) {
        return AppType::GITHUB;
    }
    
    // Check for Cloudflare
    if (view.find("cloudflare") != std::string_view::npos ||
        view.find("cf-") != std::string_view::npos) {
        return AppType::CLOUDFLARE;
    }
    
    return AppType::HTTPS;
}

} // namespace Aegis
