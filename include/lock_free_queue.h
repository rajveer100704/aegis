#ifndef LOCK_FREE_QUEUE_H
#define LOCK_FREE_QUEUE_H

#include <atomic>
#include <cstddef>
#include <optional>
#include <vector>
#include <thread>

#if defined(_MSC_VER)
#include <intrin.h>
#endif

namespace Aegis {

template <typename T, size_t Capacity = 8192>
class LockFreeSPSCQueue {
    static_assert((Capacity & (Capacity - 1)) == 0, "Capacity must be a power of 2");

public:
    LockFreeSPSCQueue() : write_idx_(0), read_idx_(0), shutdown_(false) {
        ring_.resize(Capacity);
    }

    ~LockFreeSPSCQueue() = default;

    // Push item to queue (returns immediately, returns false if full)
    bool push(T item) noexcept {
        size_t write_idx = write_idx_.load(std::memory_order_relaxed);
        size_t read_idx = read_idx_.load(std::memory_order_acquire);

        if (write_idx - read_idx >= Capacity) {
            return false; // Queue is full
        }

        ring_[write_idx & (Capacity - 1)] = std::move(item);
        write_idx_.store(write_idx + 1, std::memory_order_release);
        return true;
    }

    // Blocking push with spin-wait backpressure
    bool blockingPush(T item) noexcept {
        while (!shutdown_.load(std::memory_order_relaxed)) {
            if (push(std::move(item))) {
                return true;
            }
            spinYield();
        }
        return false;
    }

    // Pop item from queue (returns immediately, returns false if empty)
    bool pop(T& item) noexcept {
        size_t read_idx = read_idx_.load(std::memory_order_relaxed);
        size_t write_idx = write_idx_.load(std::memory_order_acquire);

        if (read_idx == write_idx) {
            return false; // Queue is empty
        }

        item = std::move(ring_[read_idx & (Capacity - 1)]);
        read_idx_.store(read_idx + 1, std::memory_order_release);
        return true;
    }

    // Blocking pop with spin-wait backpressure
    bool blockingPop(T& item) noexcept {
        while (!shutdown_.load(std::memory_order_relaxed)) {
            if (pop(item)) {
                return true;
            }
            spinYield();
        }
        return false;
    }

    size_t size() const noexcept {
        size_t write_idx = write_idx_.load(std::memory_order_relaxed);
        size_t read_idx = read_idx_.load(std::memory_order_relaxed);
        return (write_idx >= read_idx) ? (write_idx - read_idx) : 0;
    }

    bool empty() const noexcept {
        return size() == 0;
    }

    void shutdown() noexcept {
        shutdown_.store(true, std::memory_order_release);
    }

    bool isShutdown() const noexcept {
        return shutdown_.load(std::memory_order_acquire);
    }

private:
    std::vector<T> ring_;
    
    // Align index trackers to separate 64-byte boundaries to prevent false sharing
    alignas(64) std::atomic<size_t> write_idx_;
    alignas(64) std::atomic<size_t> read_idx_;
    alignas(64) std::atomic<bool> shutdown_;

    // Portably yield CPU during busy-spinning
    void spinYield() noexcept {
#if defined(__x86_64__) || defined(_M_X64)
#if defined(_MSC_VER)
        _mm_pause();
#else
        asm volatile("pause" ::: "memory");
#endif
#else
        std::this_thread::yield();
#endif
    }
};

} // namespace Aegis

#endif // LOCK_FREE_QUEUE_H
