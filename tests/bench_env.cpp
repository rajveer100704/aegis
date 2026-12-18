#include "bench_env.h"
#include "aegis_build_info.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fstream>
#include <limits>
#include <numeric>
#include <sstream>
#include <thread>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <pthread.h>
#include <sched.h>
#include <sys/utsname.h>
#include <unistd.h>
#endif

#if defined(__x86_64__) || defined(_M_X64)
#define AEGIS_BENCH_X86 1
#if defined(_MSC_VER)
#include <intrin.h>
#else
#include <cpuid.h>
#include <x86intrin.h>
#endif
#endif

namespace AegisBench {

namespace {

bool g_use_tsc = false;
double g_ns_per_tick = 1.0;
bool g_tsc_invariant = false;

#if defined(AEGIS_BENCH_X86)
void cpuid(unsigned leaf, unsigned regs[4]) {
#if defined(_MSC_VER)
    int r[4];
    __cpuid(r, static_cast<int>(leaf));
    for (int i = 0; i < 4; ++i) regs[i] = static_cast<unsigned>(r[i]);
#else
    __cpuid(leaf, regs[0], regs[1], regs[2], regs[3]);
#endif
}

std::string cpuBrandString() {
    unsigned r[4];
    cpuid(0x80000000u, r);
    if (r[0] < 0x80000004u) return "";
    char brand[49] = {0};
    for (unsigned i = 0; i < 3; ++i) {
        cpuid(0x80000002u + i, r);
        std::memcpy(brand + i * 16, r, 16);
    }
    std::string s(brand);
    // trim
    const auto b = s.find_first_not_of(' ');
    const auto e = s.find_last_not_of(' ');
    return b == std::string::npos ? "" : s.substr(b, e - b + 1);
}

bool tscInvariant() {
    unsigned r[4];
    cpuid(0x80000000u, r);
    if (r[0] < 0x80000007u) return false;
    cpuid(0x80000007u, r);
    return (r[3] >> 8) & 1u; // EDX bit 8: invariant TSC
}

inline uint64_t readTsc() noexcept {
    _mm_lfence();
    const uint64_t t = __rdtsc();
    _mm_lfence();
    return t;
}
#endif

[[maybe_unused]] std::string trim(std::string s) {
    const auto b = s.find_first_not_of(" \t\r\n\"");
    const auto e = s.find_last_not_of(" \t\r\n\"");
    return b == std::string::npos ? "" : s.substr(b, e - b + 1);
}

std::string compilerString() {
#if defined(__clang__)
    return std::string("clang ") + __clang_version__;
#elif defined(__GNUC__)
#if defined(__MINGW64__)
    return std::string("gcc ") + __VERSION__ + " (MinGW-w64)";
#else
    return std::string("gcc ") + __VERSION__;
#endif
#elif defined(_MSC_VER)
    return "msvc " + std::to_string(_MSC_FULL_VER);
#else
    return "unknown";
#endif
}

std::string utcTimestamp() {
    const std::time_t now = std::time(nullptr);
    std::tm tm{};
#if defined(_WIN32)
    gmtime_s(&tm, &now);
#else
    gmtime_r(&now, &tm);
#endif
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm);
    return buf;
}

} // namespace

void calibrateFineTimer() {
#if defined(AEGIS_BENCH_X86)
    g_tsc_invariant = tscInvariant();
    if (g_tsc_invariant) {
        // Calibrate against steady_clock over ~200 ms; take the median of 3.
        std::vector<double> rates;
        for (int i = 0; i < 3; ++i) {
            const uint64_t n0 = steadyNowNs();
            const uint64_t c0 = readTsc();
            while (steadyNowNs() - n0 < 70'000'000ULL) {
            }
            const uint64_t n1 = steadyNowNs();
            const uint64_t c1 = readTsc();
            rates.push_back(static_cast<double>(n1 - n0) / static_cast<double>(c1 - c0));
        }
        std::sort(rates.begin(), rates.end());
        g_ns_per_tick = rates[1];
        g_use_tsc = g_ns_per_tick > 0.0;
        return;
    }
#endif
    g_use_tsc = false;
    g_ns_per_tick = 1.0;
}

uint64_t steadyNowNs() noexcept {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count());
}

uint64_t fineNow() noexcept {
#if defined(AEGIS_BENCH_X86)
    if (g_use_tsc) return readTsc();
#endif
    return steadyNowNs();
}

double ticksToNs(uint64_t ticks) noexcept {
    return static_cast<double>(ticks) * g_ns_per_tick;
}

bool pinCurrentThread(int cpu, std::string& why) {
    if (cpu < 0) {
        why = "no cpu requested";
        return false;
    }
#if defined(_WIN32)
    if (cpu >= static_cast<int>(sizeof(DWORD_PTR) * 8)) {
        why = "cpu index exceeds affinity mask width (processor groups not supported)";
        return false;
    }
    const DWORD_PTR mask = DWORD_PTR{1} << cpu;
    if (SetThreadAffinityMask(GetCurrentThread(), mask) == 0) {
        why = "SetThreadAffinityMask failed, error " + std::to_string(GetLastError());
        return false;
    }
    return true;
#elif defined(__linux__)
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    const int rc = pthread_setaffinity_np(pthread_self(), sizeof(set), &set);
    if (rc != 0) {
        why = "pthread_setaffinity_np failed, rc " + std::to_string(rc);
        return false;
    }
    return true;
#else
    why = "thread affinity not supported on this platform";
    return false;
#endif
}

bool saveThreadAffinity(SavedAffinity& out) {
    out.valid = false;
#if defined(_WIN32)
    DWORD_PTR process_mask = 0, system_mask = 0;
    if (!GetProcessAffinityMask(GetCurrentProcess(), &process_mask, &system_mask)) return false;
    static_assert(sizeof(process_mask) <= sizeof(out.data), "SavedAffinity too small");
    std::memcpy(out.data, &process_mask, sizeof(process_mask));
    out.valid = true;
#elif defined(__linux__)
    cpu_set_t set;
    CPU_ZERO(&set);
    if (pthread_getaffinity_np(pthread_self(), sizeof(set), &set) != 0) return false;
    static_assert(sizeof(set) <= sizeof(out.data), "SavedAffinity too small");
    std::memcpy(out.data, &set, sizeof(set));
    out.valid = true;
#endif
    return out.valid;
}

bool restoreThreadAffinity(const SavedAffinity& saved, std::string& why) {
    if (!saved.valid) {
        why = "no saved affinity";
        return false;
    }
#if defined(_WIN32)
    DWORD_PTR mask = 0;
    std::memcpy(&mask, saved.data, sizeof(mask));
    if (SetThreadAffinityMask(GetCurrentThread(), mask) == 0) {
        why = "SetThreadAffinityMask failed, error " + std::to_string(GetLastError());
        return false;
    }
    return true;
#elif defined(__linux__)
    cpu_set_t set;
    std::memcpy(&set, saved.data, sizeof(set));
    const int rc = pthread_setaffinity_np(pthread_self(), sizeof(set), &set);
    if (rc != 0) {
        why = "pthread_setaffinity_np failed, rc " + std::to_string(rc);
        return false;
    }
    return true;
#else
    why = "thread affinity not supported on this platform";
    return false;
#endif
}

int savedAffinityCpuCount(const SavedAffinity& saved) {
#if defined(__linux__)
    if (!saved.valid) return -1;
    cpu_set_t set;
    std::memcpy(&set, saved.data, sizeof(set));
    return CPU_COUNT(&set);
#else
    (void)saved;
    return -1;
#endif
}

int currentThreadCpuCount() {
#if defined(__linux__)
    cpu_set_t set;
    CPU_ZERO(&set);
    if (pthread_getaffinity_np(pthread_self(), sizeof(set), &set) != 0) return -1;
    return CPU_COUNT(&set);
#else
    return -1;
#endif
}

EnvInfo collectEnv() {
    EnvInfo e;
    calibrateFineTimer();

#if defined(AEGIS_BENCH_X86)
    e.cpu_model = cpuBrandString();
#endif
#if defined(__linux__)
    if (e.cpu_model.empty()) {
        std::ifstream f("/proc/cpuinfo");
        std::string line;
        while (std::getline(f, line)) {
            if (line.rfind("model name", 0) == 0) {
                e.cpu_model = trim(line.substr(line.find(':') + 1));
                break;
            }
        }
    }
#endif
    if (e.cpu_model.empty()) e.cpu_model = "unknown";

    e.hardware_concurrency = std::thread::hardware_concurrency();
#if defined(_WIN32)
    e.logical_processors = static_cast<unsigned>(GetActiveProcessorCount(ALL_PROCESSOR_GROUPS));
    {
        using RtlGetVersionFn = LONG(WINAPI*)(PRTL_OSVERSIONINFOW);
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        RTL_OSVERSIONINFOW vi{};
        vi.dwOSVersionInfoSize = sizeof(vi);
        auto fn = ntdll ? reinterpret_cast<RtlGetVersionFn>(reinterpret_cast<void*>(GetProcAddress(ntdll, "RtlGetVersion")))
                        : nullptr;
        if (fn && fn(&vi) == 0) {
            e.os = "Windows " + std::to_string(vi.dwMajorVersion) + "." + std::to_string(vi.dwMinorVersion) +
                   " build " + std::to_string(vi.dwBuildNumber);
        } else {
            e.os = "Windows (version unavailable)";
        }
        e.kernel = "n/a";
    }
#else
    {
        const long n = sysconf(_SC_NPROCESSORS_ONLN);
        e.logical_processors = n > 0 ? static_cast<unsigned>(n) : 0;
        struct utsname u{};
        if (uname(&u) == 0) {
            e.kernel = std::string(u.sysname) + " " + u.release;
        } else {
            e.kernel = "unknown";
        }
        std::ifstream f("/etc/os-release");
        std::string line;
        while (std::getline(f, line)) {
            if (line.rfind("PRETTY_NAME=", 0) == 0) {
                e.os = trim(line.substr(12));
                break;
            }
        }
        if (e.os.empty()) e.os = e.kernel;
    }
#endif

#if defined(__x86_64__) || defined(_M_X64)
    e.arch = "x86_64";
#elif defined(__aarch64__) || defined(_M_ARM64)
    e.arch = "aarch64";
#else
    e.arch = AEGIS_CMAKE_SYSTEM_PROCESSOR;
#endif
    e.compiler = compilerString();
    e.cxx_standard = std::to_string(__cplusplus);
    e.build_type = AEGIS_BUILD_TYPE;
    e.cxx_flags = AEGIS_CXX_FLAGS;
    e.sanitizer = AEGIS_SANITIZER_NAME;
    e.git_sha = AEGIS_GIT_SHA;
    e.git_dirty = AEGIS_GIT_DIRTY;
    e.timestamp_utc = utcTimestamp();
    e.timer_source = g_use_tsc ? "tsc" : "steady_clock";
    e.timer_ns_per_tick = g_ns_per_tick;
    e.tsc_invariant = g_tsc_invariant;

    // Timer overhead: median of back-to-back reads.
    {
        std::vector<double> d;
        d.reserve(10001);
        for (int i = 0; i < 10001; ++i) {
            const uint64_t a = fineNow();
            const uint64_t b = fineNow();
            d.push_back(ticksToNs(b - a));
        }
        std::nth_element(d.begin(), d.begin() + static_cast<long>(d.size() / 2), d.end());
        e.timer_overhead_ns = d[d.size() / 2];
    }
    // steady_clock observable resolution: smallest non-zero step.
    {
        uint64_t best = std::numeric_limits<uint64_t>::max();
        for (int i = 0; i < 2000; ++i) {
            const uint64_t a = steadyNowNs();
            uint64_t b = steadyNowNs();
            while (b == a) b = steadyNowNs();
            best = std::min(best, b - a);
        }
        e.steady_clock_resolution_ns = static_cast<double>(best);
    }
    return e;
}

// ---------------------------------------------------------------- statistics

double tCritical95(size_t dof) noexcept {
    // Two-sided 95% Student t critical values.
    static const double table[] = {
        0.0,    12.706, 4.303, 3.182, 2.776, 2.571, 2.447, 2.365, 2.306, 2.262, 2.228,
        2.201,  2.179,  2.160, 2.145, 2.131, 2.120, 2.110, 2.101, 2.093, 2.086,
        2.080,  2.074,  2.069, 2.064, 2.060, 2.056, 2.052, 2.048, 2.045, 2.042};
    if (dof == 0) return std::numeric_limits<double>::quiet_NaN();
    if (dof <= 30) return table[dof];
    if (dof <= 60) return 2.000;
    if (dof <= 120) return 1.980;
    return 1.960;
}

Summary summarize(std::vector<double> v) {
    Summary s;
    s.n = v.size();
    if (v.empty()) return s;
    std::sort(v.begin(), v.end());
    s.min = v.front();
    s.max = v.back();
    s.mean = std::accumulate(v.begin(), v.end(), 0.0) / static_cast<double>(v.size());
    s.median = (v.size() % 2) ? v[v.size() / 2] : 0.5 * (v[v.size() / 2 - 1] + v[v.size() / 2]);
    if (v.size() >= 2) {
        double ss = 0.0;
        for (double x : v) ss += (x - s.mean) * (x - s.mean);
        s.stddev = std::sqrt(ss / static_cast<double>(v.size() - 1));
        const double half = tCritical95(v.size() - 1) * s.stddev / std::sqrt(static_cast<double>(v.size()));
        s.ci95_low = s.mean - half;
        s.ci95_high = s.mean + half;
        s.has_ci = true;
    }
    return s;
}

Percentiles percentiles(std::vector<double> samples) {
    Percentiles p;
    p.samples = samples.size();
    if (samples.empty()) return p;
    std::sort(samples.begin(), samples.end());
    auto rank = [&](double q) {
        size_t idx = static_cast<size_t>(std::ceil(q * static_cast<double>(samples.size())));
        if (idx == 0) idx = 1;
        return samples[std::min(idx, samples.size()) - 1];
    };
    const double nan = std::numeric_limits<double>::quiet_NaN();
    p.p50 = rank(0.50);
    p.p95 = samples.size() >= 20 ? rank(0.95) : nan;
    p.p99 = samples.size() >= 100 ? rank(0.99) : nan;
    p.p999 = samples.size() >= 1000 ? rank(0.999) : nan;
    p.max = samples.back();
    p.valid = true;
    return p;
}

std::string jsonEscape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 2);
    for (char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(static_cast<unsigned char>(c)));
                    out += buf;
                } else {
                    out += c;
                }
        }
    }
    return out;
}

std::string jsonNumber(double v) {
    if (!std::isfinite(v)) return "null";
    char buf[64];
    if (v == std::floor(v) && std::fabs(v) < 1e15) {
        std::snprintf(buf, sizeof(buf), "%.0f", v); // exact integers (counts)
    } else {
        std::snprintf(buf, sizeof(buf), "%.6g", v); // measurements: 6 significant digits
    }
    return buf;
}

} // namespace AegisBench
