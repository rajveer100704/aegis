#ifndef AEGIS_BENCH_ENV_H
#define AEGIS_BENCH_ENV_H

// Benchmark infrastructure: environment metadata, optional CPU affinity,
// timers and summary statistics. Kept separate from the benchmarks so the
// measurement code itself stays small.

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace AegisBench {

struct EnvInfo {
    std::string cpu_model;          // "unknown" if not detectable
    unsigned logical_processors = 0;
    unsigned hardware_concurrency = 0;
    std::string os;                 // name + version
    std::string kernel;             // Linux uname release (WSL is visible here)
    std::string arch;
    std::string compiler;
    std::string cxx_standard;
    std::string build_type;
    std::string cxx_flags;
    std::string sanitizer;
    std::string git_sha;
    std::string git_dirty;
    std::string timestamp_utc;
    std::string timer_source;       // "tsc" or "steady_clock"
    double timer_ns_per_tick = 0.0;
    bool tsc_invariant = false;
    double timer_overhead_ns = 0.0; // median cost of one timestamp read
    double steady_clock_resolution_ns = 0.0;
};

EnvInfo collectEnv();

// Pin the calling thread to `cpu`. Returns false (and fills `why`) if pinning
// is unsupported or fails; callers continue unpinned.
bool pinCurrentThread(int cpu, std::string& why);

// CPU affinity of a thread, saved so a pinned thread can be restored before it
// creates threads: on Linux a new thread inherits its creator's mask. Opaque
// storage: cpu_set_t on Linux, the process affinity mask on Windows (where
// new threads take the process mask, not the creator's).
struct SavedAffinity {
    bool valid = false;
    alignas(8) unsigned char data[256] = {};
};
// Saves the calling thread's affinity. Returns false if unsupported.
bool saveThreadAffinity(SavedAffinity& out);
// Restores a saved affinity on the calling thread.
bool restoreThreadAffinity(const SavedAffinity& saved, std::string& why);
// Number of CPUs in a saved affinity / the calling thread's current affinity,
// or -1 where it cannot be determined (Windows thread affinity is write-only).
int savedAffinityCpuCount(const SavedAffinity& saved);
int currentThreadCpuCount();

// ---------------------------------------------------------------- timing

// Monotonic nanoseconds (std::chrono::steady_clock).
uint64_t steadyNowNs() noexcept;

// Fine-grained timestamp: TSC ticks on x86-64 when the TSC is invariant,
// otherwise steady_clock nanoseconds. Convert with ticksToNs().
uint64_t fineNow() noexcept;
double ticksToNs(uint64_t ticks) noexcept;
// Must be called once (collectEnv() does it) before fineNow()/ticksToNs().
void calibrateFineTimer();

// ---------------------------------------------------------------- statistics

struct Summary {
    size_t n = 0;
    double min = 0, max = 0, mean = 0, median = 0, stddev = 0;
    // 95% confidence interval for the mean, Student t with n-1 dof.
    // Only filled when n >= 2.
    double ci95_low = 0, ci95_high = 0;
    bool has_ci = false;
};

Summary summarize(std::vector<double> values);

struct Percentiles {
    size_t samples = 0;
    double p50 = 0, p95 = 0, p99 = 0, p999 = 0, max = 0;
    bool valid = false;
};

// Nearest-rank percentiles. p99 is only reported with >= 100 samples and
// p99.9 with >= 1000, otherwise they are marked invalid via NaN in JSON.
Percentiles percentiles(std::vector<double> samples);

double tCritical95(size_t dof) noexcept;

std::string jsonEscape(std::string_view s);
std::string jsonNumber(double v); // "null" for NaN/inf

} // namespace AegisBench

#endif // AEGIS_BENCH_ENV_H
