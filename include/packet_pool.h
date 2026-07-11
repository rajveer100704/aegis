#ifndef PACKET_POOL_H
#define PACKET_POOL_H

#include <vector>
#include <atomic>
#include <cstdint>
#include <memory>
#include "lock_free_queue.h"

namespace Aegis {

struct PacketBlock {
    alignas(64) uint8_t data[2048];
    std::atomic<uint32_t> ref_count{0};
};

class PacketBufferPool {
public:
    static constexpr size_t PoolSize = 65536; // Must be a power of 2

    PacketBufferPool();
    ~PacketBufferPool() = default;

    // Non-copyable
    PacketBufferPool(const PacketBufferPool&) = delete;
    PacketBufferPool& operator=(const PacketBufferPool&) = delete;

    // Acquire a free block index (returns -1 if empty)
    [[nodiscard]] int32_t acquireBlock() noexcept;

    // Release block index back to the pool
    void releaseBlock(uint32_t block_idx) noexcept;

    // Increment reference count for shared reading
    void retainBlock(uint32_t block_idx) noexcept;

    // Get pointer to raw block data
    [[nodiscard]] uint8_t* getBlockData(uint32_t block_idx) noexcept;
    [[nodiscard]] const uint8_t* getBlockData(uint32_t block_idx) const noexcept;

    [[nodiscard]] size_t getFreeCount() const noexcept {
        return free_indices_.size();
    }

private:
    std::unique_ptr<PacketBlock[]> blocks_;
    LockFreeSPSCQueue<uint32_t, PoolSize> free_indices_;
};

} // namespace Aegis

#endif // PACKET_POOL_H
