#ifndef LOCK_FREE_QUEUE_H
#define LOCK_FREE_QUEUE_H

#include <atomic>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <thread>
#include <type_traits>
#include <utility>

#if defined(_MSC_VER)
#include <intrin.h>
#endif

namespace Aegis {

// Portable CPU relaxation hint for spin loops.
inline void cpuRelax() noexcept {
#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)
#if defined(_MSC_VER)
    _mm_pause();
#else
    __builtin_ia32_pause();
#endif
#elif defined(__aarch64__)
    asm volatile("yield" ::: "memory");
#else
    std::this_thread::yield();
#endif
}

// Bounded spin-then-yield backoff used by the blocking operations. It is a
// CPU-politeness measure only; no correctness property depends on it.
class SpinBackoff {
public:
    void pause() noexcept {
        if (spins_ < kSpinLimit) {
            ++spins_;
            cpuRelax();
        } else {
            std::this_thread::yield();
        }
    }
    void reset() noexcept { spins_ = 0; }

private:
    static constexpr unsigned kSpinLimit = 64;
    unsigned spins_ = 0;
};

#if defined(AEGIS_QUEUE_CONTRACT_CHECKS)
// Contract-violation reporting for checked builds (enabled automatically in
// sanitizer builds). The default handler prints and aborts; tests may install
// a recording handler.
using QueueContractHandler = void (*)(const char* message);
inline void defaultQueueContractHandler(const char* message) {
    std::fprintf(stderr, "LockFreeSPSCQueue contract violation: %s\n", message);
    std::abort();
}
inline std::atomic<QueueContractHandler>& queueContractHandler() noexcept {
    static std::atomic<QueueContractHandler> handler{&defaultQueueContractHandler};
    return handler;
}
#endif

// ============================================================================
// LockFreeSPSCQueue
//
// Bounded, wait-free (for try* operations) single-producer / single-consumer
// ring buffer.
//
// CONCURRENCY CONTRACT
//   * Exactly one thread may call the producer operations (push / tryPush /
//     blockingPush) at any time, and exactly one thread may call the consumer
//     operations (pop / tryPop / blockingPop / drained). The roles may move
//     between threads only through an external happens-before edge (e.g.
//     thread join). This is NOT an MPSC/MPMC queue: two concurrent producers
//     or two concurrent consumers are a data race.
//   * size()/empty() may be called from any thread but are only exact when
//     both sides are quiescent.
//
// MEMORY ORDERING
//   * The producer writes the slot, then publishes it with a release store of
//     write_idx_. The consumer's acquire load of write_idx_ synchronises with
//     that store, so the slot contents are visible before it reads them.
//   * Symmetrically, the consumer moves the element out, then releases the
//     slot with a release store of read_idx_; the producer's acquire load of
//     read_idx_ guarantees the consumer has finished with the slot before the
//     producer overwrites it.
//   * Each side owns its index (relaxed load of its own index is sufficient)
//     and keeps a private cached copy of the other side's index so that the
//     shared cache line is only touched when the queue looks full/empty.
//   * Indices are free-running size_t counters. Capacity is a power of two and
//     therefore divides 2^N, so (write - read) and (idx & mask) stay correct
//     across unsigned wraparound.
//
// CLOSE: graceful end-of-stream (the only completion signal)
//   * PRECONDITION: close() happens-after the producer's last push. It is
//     called by the producer thread itself, or by a thread that has joined
//     (or otherwise synchronised with) the producer. Calling close() while a
//     push may be in progress is a contract violation; checked builds
//     (AEGIS_QUEUE_CONTRACT_CHECKS) report every close() that overlaps an
//     in-progress push (see close() for why the check is complete).
//   * Why the precondition is necessary: a producer can pass the "closed?"
//     check, be preempted, and publish its element only after the consumer
//     has seen `closed` and found the queue empty. No memory ordering
//     prevents that (the producer simply has not stored yet); only a
//     per-push handshake would, which costs a full fence on every push.
//   * Guarantee under the precondition: the consumer's acquire load of
//     `closed` synchronises with close(), so every pushed element is visible;
//     blockingPop() returns false only when the queue is closed and empty,
//     and from then on no element can appear (drained() stays true).
//   * Pushes after close() fail and leave the argument untouched.
//
// CANCEL: abort from any thread (NOT a completion signal)
//   * cancel() may be called from any thread at any time to wake a producer
//     blocked in blockingPush() (it returns false, caller keeps the element)
//     or a consumer blocked in blockingPop() (it returns false).
//   * A push racing with cancel() either fails (caller keeps the element) or
//     succeeds; a successful one may land after the consumer has already
//     returned false. Elements are never destroyed or duplicated: after
//     joining both threads the owner must reclaim leftovers with pop().
//     The pipeline never uses cancel().
//
// ALLOCATION
//   The ring is allocated once in the constructor. push/pop never allocate,
//   provided T's copy/move assignment does not allocate.
// ============================================================================
template <typename T, size_t Capacity = 8192>
class LockFreeSPSCQueue {
    static_assert(Capacity > 0, "Capacity must be non-zero");
    static_assert((Capacity & (Capacity - 1)) == 0, "Capacity must be a power of 2");
    static_assert(std::is_default_constructible<T>::value,
                  "T must be default constructible (slots are pre-constructed)");

    static constexpr size_t kMask = Capacity - 1;
    static constexpr size_t kCacheLine = 64;

    static constexpr bool kNothrowCopy = std::is_nothrow_copy_assignable<T>::value;
    static constexpr bool kNothrowMove = std::is_nothrow_move_assignable<T>::value;

public:
    LockFreeSPSCQueue() : ring_(new T[Capacity]()) {}
    ~LockFreeSPSCQueue() = default;

    LockFreeSPSCQueue(const LockFreeSPSCQueue&) = delete;
    LockFreeSPSCQueue& operator=(const LockFreeSPSCQueue&) = delete;

    static constexpr size_t capacity() noexcept { return Capacity; }

    // ------------------------------------------------------------------ producer

    // Non-blocking push. Returns false if the queue is full or closed. On
    // failure the argument is left untouched.
    bool tryPush(const T& item) noexcept(kNothrowCopy) { return emplaceImpl(item); }
    bool tryPush(T&& item) noexcept(kNothrowMove) { return emplaceImpl(std::move(item)); }

    // Backwards-compatible names.
    bool push(const T& item) noexcept(kNothrowCopy) { return emplaceImpl(item); }
    bool push(T&& item) noexcept(kNothrowMove) { return emplaceImpl(std::move(item)); }

    // Spin until there is space or the queue is closed. Returns false only if
    // the queue was closed; the caller still owns `item` in that case.
    bool blockingPush(const T& item) noexcept(kNothrowCopy) { return blockingPushImpl(item); }
    bool blockingPush(T&& item) noexcept(kNothrowMove) { return blockingPushImpl(std::move(item)); }

    // Graceful close: end of stream. Idempotent. Must happen-after the
    // producer's last push (see class comment).
    void close() noexcept {
#if defined(AEGIS_QUEUE_CONTRACT_CHECKS)
        // Every push brackets itself with two RMWs on contract_ (set, then
        // clear kInFlight), and close() performs one RMW setting kClosing
        // BEFORE it stores closed_. RMWs on one object are totally ordered
        // and each reads the value immediately before it, so exactly one of
        // the following holds for any push:
        //   * close's RMW precedes the push's set: the push reads kClosing
        //     and fails (nothing is published);
        //   * it falls between set and clear: it reads kInFlight -> reported;
        //   * it follows the clear: it reads (synchronises with) the clear,
        //     so the publication happens-before the closed_ store below and
        //     a consumer that sees `closed` also sees the element.
        // A separate in-flight flag plus a load in close() is NOT enough:
        // the producer can publish and clear its flag between close's store
        // and its load, stranding the element unreported.
        const unsigned prev = contract_.fetch_or(kClosing, std::memory_order_acq_rel);
        if (prev & kInFlight) {
            queueContractHandler().load()(
                "close() overlapped an in-progress push; close() must happen-after "
                "the producer's last push (use cancel() to abort)");
        }
        closed_.store(true, std::memory_order_release);
#else
        closed_.store(true, std::memory_order_release);
#endif
    }

    // Abort from any thread: wakes blocked producer/consumer. Not a completion
    // signal; see class comment.
    void cancel() noexcept { closed_.store(true, std::memory_order_release); }

    // Backwards-compatible alias: shutdown() now means graceful close (it no
    // longer makes blockingPop() abandon queued elements). Same precondition.
    void shutdown() noexcept { close(); }

    [[nodiscard]] bool isClosed() const noexcept { return closed_.load(std::memory_order_acquire); }
    [[nodiscard]] bool isShutdown() const noexcept { return isClosed(); }

    // ------------------------------------------------------------------ consumer

    // Non-blocking pop. Returns false if the queue is empty.
    bool tryPop(T& out) noexcept(kNothrowMove) {
        const size_t r = consumer_.read_idx.load(std::memory_order_relaxed);
        if (r == consumer_.cached_write) {
            consumer_.cached_write = producer_.write_idx.load(std::memory_order_acquire);
            if (r == consumer_.cached_write) {
                return false;
            }
        }
        out = std::move(ring_[r & kMask]);
        consumer_.read_idx.store(r + 1, std::memory_order_release);
        return true;
    }

    bool pop(T& out) noexcept(kNothrowMove) { return tryPop(out); }

    // Spin until an element is available (returns true) or the queue is closed
    // and fully drained (returns false).
    bool blockingPop(T& out) noexcept(kNothrowMove) {
        SpinBackoff backoff;
        for (;;) {
            if (tryPop(out)) {
                return true;
            }
            if (isClosed()) {
                // The acquire load of closed_ synchronises with close(); every
                // push that happened-before close() is now visible, so one more
                // attempt is enough to distinguish "closed and drained" from
                // "closed with residual elements".
                return tryPop(out);
            }
            backoff.pause();
        }
    }

    // Consumer-side: true when the queue is closed and contains no element.
    // After close() (with its precondition met) this is final: no new element
    // can appear. After cancel() it is only a snapshot.
    [[nodiscard]] bool drained() const noexcept {
        if (!isClosed()) {
            return false;
        }
        const size_t r = consumer_.read_idx.load(std::memory_order_relaxed);
        return r == producer_.write_idx.load(std::memory_order_acquire);
    }

    // ------------------------------------------------------------------ observers

    // Approximate when called concurrently with push/pop; exact when quiescent.
    [[nodiscard]] size_t size() const noexcept {
        const size_t r = consumer_.read_idx.load(std::memory_order_acquire);
        const size_t w = producer_.write_idx.load(std::memory_order_acquire);
        const size_t n = w - r; // well-defined unsigned arithmetic
        // A third-thread observer can see a newer read index than write index.
        return n > Capacity ? 0 : n;
    }

    [[nodiscard]] bool empty() const noexcept { return size() == 0; }

private:
    template <typename U>
    bool emplaceImpl(U&& item) noexcept(std::is_nothrow_assignable<T&, U&&>::value) {
#if defined(AEGIS_QUEUE_CONTRACT_CHECKS)
        // See close(): the set/clear RMWs bracket the whole push, including
        // the element assignment and the publication of write_idx.
        struct InFlight {
            std::atomic<unsigned>& word;
            unsigned prev;
            explicit InFlight(std::atomic<unsigned>& w) noexcept
                : word(w), prev(w.fetch_or(kInFlight, std::memory_order_acq_rel)) {}
            ~InFlight() { word.fetch_and(~kInFlight, std::memory_order_release); }
        } in_flight_guard(contract_);
        if ((in_flight_guard.prev & kClosing) || closed_.load(std::memory_order_acquire)) {
            return false;
        }
#else
        if (closed_.load(std::memory_order_relaxed)) {
            return false;
        }
#endif
        const size_t w = producer_.write_idx.load(std::memory_order_relaxed);
        if (w - producer_.cached_read >= Capacity) {
            producer_.cached_read = consumer_.read_idx.load(std::memory_order_acquire);
            if (w - producer_.cached_read >= Capacity) {
                return false; // full
            }
        }
        ring_[w & kMask] = std::forward<U>(item);
        producer_.write_idx.store(w + 1, std::memory_order_release);
        return true;
    }

    template <typename U>
    bool blockingPushImpl(U&& item) noexcept(std::is_nothrow_assignable<T&, U&&>::value) {
        SpinBackoff backoff;
        for (;;) {
            if (closed_.load(std::memory_order_acquire)) {
                return false;
            }
            // emplaceImpl only consumes `item` when it returns true.
            if (emplaceImpl(std::forward<U>(item))) {
                return true;
            }
            backoff.pause();
        }
    }

    // Producer-owned line: its index plus its cached view of the consumer.
    struct alignas(kCacheLine) ProducerState {
        std::atomic<size_t> write_idx{0};
        size_t cached_read = 0;
    };
    // Consumer-owned line.
    struct alignas(kCacheLine) ConsumerState {
        std::atomic<size_t> read_idx{0};
        size_t cached_write = 0;
    };

    // Read-mostly line shared by both sides.
    alignas(kCacheLine) const std::unique_ptr<T[]> ring_;
    alignas(kCacheLine) std::atomic<bool> closed_{false};
    ProducerState producer_;
    ConsumerState consumer_;
#if defined(AEGIS_QUEUE_CONTRACT_CHECKS)
    // Checked builds only: kInFlight while a push runs, kClosing once close()
    // has begun. Written by both the producer and the closing thread.
    static constexpr unsigned kInFlight = 1u;
    static constexpr unsigned kClosing = 2u;
    alignas(kCacheLine) std::atomic<unsigned> contract_{0};
#endif
};

} // namespace Aegis

#endif // LOCK_FREE_QUEUE_H
