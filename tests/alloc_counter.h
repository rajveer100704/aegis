#ifndef AEGIS_ALLOC_COUNTER_H
#define AEGIS_ALLOC_COUNTER_H

#include <cstdint>

// Test/benchmark-only heap allocation counter.
//
// When built with AEGIS_ALLOC_COUNTER=1, alloc_counter.cpp replaces the global
// operator new/delete family with malloc-based versions that increment a
// THREAD-LOCAL counter while counting is enabled on that thread. Counting is
// per thread so allocations made concurrently by unrelated threads (e.g. the
// test harness) are not attributed to the code under measurement.
//
// Only operator new is observed. Direct malloc calls (e.g. inside the C
// runtime or emulated TLS) are not counted.
//
// Sanitizer builds disable the replacement (sanitizers interpose the
// allocator); available() then returns false.
namespace AegisTest {

struct AllocCounter {
    static bool available() noexcept;

    // Enable counting on the calling thread and reset its counter.
    static void begin() noexcept;
    // Disable counting on the calling thread; returns allocations observed
    // since begin().
    static uint64_t end() noexcept;
};

// RAII helper.
class AllocScope {
public:
    AllocScope() noexcept { AllocCounter::begin(); }
    ~AllocScope() { if (!finished_) AllocCounter::end(); }
    uint64_t finish() noexcept { finished_ = true; return AllocCounter::end(); }

    AllocScope(const AllocScope&) = delete;
    AllocScope& operator=(const AllocScope&) = delete;

private:
    bool finished_ = false;
};

} // namespace AegisTest

#endif // AEGIS_ALLOC_COUNTER_H
