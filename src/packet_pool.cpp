#include "packet_pool.h"
#include <stdexcept>

namespace Aegis {

PacketBufferPool::PacketBufferPool() {
    blocks_ = std::make_unique<PacketBlock[]>(PoolSize);
    for (uint32_t i = 0; i < PoolSize; ++i) {
        blocks_[i].ref_count.store(0, std::memory_order_relaxed);
        free_indices_.push(i);
    }
}

int32_t PacketBufferPool::acquireBlock() noexcept {
    uint32_t idx = 0;
    if (free_indices_.pop(idx)) {
        blocks_[idx].ref_count.store(1, std::memory_order_release);
        return static_cast<int32_t>(idx);
    }
    return -1; // Out of memory frames
}

void PacketBufferPool::releaseBlock(uint32_t block_idx) noexcept {
    if (block_idx >= PoolSize) return;

    if (blocks_[block_idx].ref_count.fetch_sub(1, std::memory_order_acq_rel) == 1) {
        free_indices_.push(block_idx);
    }
}

void PacketBufferPool::retainBlock(uint32_t block_idx) noexcept {
    if (block_idx >= PoolSize) return;
    blocks_[block_idx].ref_count.fetch_add(1, std::memory_order_relaxed);
}

uint8_t* PacketBufferPool::getBlockData(uint32_t block_idx) noexcept {
    if (block_idx >= PoolSize) return nullptr;
    return blocks_[block_idx].data;
}

const uint8_t* PacketBufferPool::getBlockData(uint32_t block_idx) const noexcept {
    if (block_idx >= PoolSize) return nullptr;
    return blocks_[block_idx].data;
}

} // namespace Aegis
