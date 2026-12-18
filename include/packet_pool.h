#ifndef PACKET_POOL_H
#define PACKET_POOL_H

#include <atomic>
#include <cstdint>
#include <memory>
#include "lock_free_queue.h"

namespace Aegis {

struct PacketBlock {
    static constexpr size_t kDataSize = 2048;
    alignas(64) uint8_t data[kDataSize];
    std::atomic<uint32_t> ref_count{0};
};

// ============================================================================
// PacketBufferPool
//
// Fixed set of PoolSize packet blocks, allocated once at construction. The
// free list is a LockFreeSPSCQueue of block indices, which imposes a strict
// threading contract:
//
//   * acquireBlock() is the free list's CONSUMER: only one thread (the
//     ingestion reader in DPIEngine) may call it at a time.
//   * releaseBlock() is the free list's PRODUCER when it drops the last
//     reference: only one thread (the output writer in DPIEngine) may perform
//     final releases at a time.
//   * Construction and any use after all pipeline threads are joined are
//     single-threaded and therefore unrestricted.
//
// retainBlock() permits multiple logical holders, but the final release must
// still happen on the designated releaser thread.
//
// Misuse that can be detected cheaply is counted rather than corrupting the
// free list: releasing a block whose reference count is already zero (a
// double release) or an out-of-range index is rejected and recorded in
// getInvalidReleaseCount().
// ============================================================================
class PacketBufferPool {
public:
    static constexpr size_t PoolSize = 65536; // Must be a power of 2
    static constexpr size_t BlockSize = PacketBlock::kDataSize;

    PacketBufferPool();
    ~PacketBufferPool() = default;

    PacketBufferPool(const PacketBufferPool&) = delete;
    PacketBufferPool& operator=(const PacketBufferPool&) = delete;

    // Acquire a free block index (returns -1 if the pool is exhausted).
    [[nodiscard]] int32_t acquireBlock() noexcept;

    // Drop one reference; the block returns to the free list when the count
    // reaches zero.
    void releaseBlock(uint32_t block_idx) noexcept;

    // Add a reference to a block that is currently held.
    void retainBlock(uint32_t block_idx) noexcept;

    [[nodiscard]] uint8_t* getBlockData(uint32_t block_idx) noexcept;
    [[nodiscard]] const uint8_t* getBlockData(uint32_t block_idx) const noexcept;

    // Exact when the pool is quiescent, approximate otherwise.
    [[nodiscard]] size_t getFreeCount() const noexcept { return free_indices_.size(); }
    [[nodiscard]] size_t getOutstandingCount() const noexcept { return PoolSize - getFreeCount(); }

    [[nodiscard]] uint64_t getInvalidReleaseCount() const noexcept {
        return invalid_releases_.load(std::memory_order_relaxed);
    }

private:
    std::unique_ptr<PacketBlock[]> blocks_;
    LockFreeSPSCQueue<uint32_t, PoolSize> free_indices_;
    std::atomic<uint64_t> invalid_releases_{0};
};

} // namespace Aegis

#endif // PACKET_POOL_H
