#include "alloc_counter.h"

#if defined(AEGIS_ALLOC_COUNTER) && AEGIS_ALLOC_COUNTER

#include <cstdlib>
#include <new>

#if defined(_WIN32)
#include <malloc.h>
#endif

namespace {

// Plain thread-locals (no constructors) so that accessing them from inside
// operator new cannot recurse into operator new.
thread_local bool t_counting = false;
thread_local uint64_t t_count = 0;
thread_local uint64_t t_fail_countdown = 0; // 0 = no injected failure armed

inline void note() noexcept {
    if (t_counting) {
        ++t_count;
    }
}

void* allocOrNull(std::size_t size) noexcept {
    note();
    return std::malloc(size == 0 ? 1 : size);
}

bool injectedFailure() noexcept {
    return t_fail_countdown != 0 && --t_fail_countdown == 0;
}

void* allocOrThrow(std::size_t size) {
    if (injectedFailure()) throw std::bad_alloc();
    void* p = allocOrNull(size);
    if (!p) throw std::bad_alloc();
    return p;
}

void* alignedAllocOrNull(std::size_t size, std::size_t align) noexcept {
    note();
    if (size == 0) size = 1;
#if defined(_WIN32)
    return _aligned_malloc(size, align);
#else
    void* p = nullptr;
    if (align < sizeof(void*)) align = sizeof(void*);
    return posix_memalign(&p, align, size) == 0 ? p : nullptr;
#endif
}

void* alignedAllocOrThrow(std::size_t size, std::size_t align) {
    if (injectedFailure()) throw std::bad_alloc();
    void* p = alignedAllocOrNull(size, align);
    if (!p) throw std::bad_alloc();
    return p;
}

void alignedFree(void* p) noexcept {
#if defined(_WIN32)
    _aligned_free(p);
#else
    std::free(p);
#endif
}

} // namespace

// ---- replaceable global allocation functions ([new.delete]) ----

void* operator new(std::size_t size) { return allocOrThrow(size); }
void* operator new[](std::size_t size) { return allocOrThrow(size); }
void* operator new(std::size_t size, const std::nothrow_t&) noexcept { return allocOrNull(size); }
void* operator new[](std::size_t size, const std::nothrow_t&) noexcept { return allocOrNull(size); }

void operator delete(void* p) noexcept { std::free(p); }
void operator delete[](void* p) noexcept { std::free(p); }
void operator delete(void* p, std::size_t) noexcept { std::free(p); }
void operator delete[](void* p, std::size_t) noexcept { std::free(p); }
void operator delete(void* p, const std::nothrow_t&) noexcept { std::free(p); }
void operator delete[](void* p, const std::nothrow_t&) noexcept { std::free(p); }

void* operator new(std::size_t size, std::align_val_t al) {
    return alignedAllocOrThrow(size, static_cast<std::size_t>(al));
}
void* operator new[](std::size_t size, std::align_val_t al) {
    return alignedAllocOrThrow(size, static_cast<std::size_t>(al));
}
void* operator new(std::size_t size, std::align_val_t al, const std::nothrow_t&) noexcept {
    return alignedAllocOrNull(size, static_cast<std::size_t>(al));
}
void* operator new[](std::size_t size, std::align_val_t al, const std::nothrow_t&) noexcept {
    return alignedAllocOrNull(size, static_cast<std::size_t>(al));
}

void operator delete(void* p, std::align_val_t) noexcept { alignedFree(p); }
void operator delete[](void* p, std::align_val_t) noexcept { alignedFree(p); }
void operator delete(void* p, std::size_t, std::align_val_t) noexcept { alignedFree(p); }
void operator delete[](void* p, std::size_t, std::align_val_t) noexcept { alignedFree(p); }
void operator delete(void* p, std::align_val_t, const std::nothrow_t&) noexcept { alignedFree(p); }
void operator delete[](void* p, std::align_val_t, const std::nothrow_t&) noexcept { alignedFree(p); }

namespace AegisTest {

bool AllocCounter::available() noexcept { return true; }

void AllocCounter::begin() noexcept {
    t_count = 0;
    t_counting = true;
}

uint64_t AllocCounter::end() noexcept {
    t_counting = false;
    return t_count;
}

void AllocCounter::failNthAllocation(uint64_t n) noexcept { t_fail_countdown = n; }

} // namespace AegisTest

#else // counting disabled

namespace AegisTest {

bool AllocCounter::available() noexcept { return false; }
void AllocCounter::begin() noexcept {}
uint64_t AllocCounter::end() noexcept { return 0; }
void AllocCounter::failNthAllocation(uint64_t) noexcept {}

} // namespace AegisTest

#endif
