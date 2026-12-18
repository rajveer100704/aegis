#include "packet_pool.h"

namespace Aegis {

PacketBufferPool::PacketBufferPool() : blocks_(std::make_unique<PacketBlock[]>(PoolSize)) {
    for (uint32_t i = 0; i < PoolSize; ++i) {
        blocks_[i].ref_count.store(0, std::memory_order_relaxed);
        free_indices_.push(i);
    }
}

int32_t PacketBufferPool::acquireBlock() noexcept {
    uint32_t idx = 0;
    if (free_indices_.pop(idx)) {
        // Relaxed is sufficient: the SPSC free list already orders this block's
        // previous release before this acquisition.
        blocks_[idx].ref_count.store(1, std::memory_order_relaxed);
        return static_cast<int32_t>(idx);
    }
    return -1; // Pool exhausted
}

void PacketBufferPool::releaseBlock(uint32_t block_idx) noexcept {
    if (block_idx >= PoolSize) {
        invalid_releases_.fetch_add(1, std::memory_order_relaxed);
        return;
    }

    std::atomic<uint32_t>& rc = blocks_[block_idx].ref_count;
    uint32_t current = rc.load(std::memory_order_relaxed);
    for (;;) {
        if (current == 0) {
            // Double release: refuse rather than pushing a duplicate index onto
            // the free list (which would hand the same block out twice).
            invalid_releases_.fetch_add(1, std::memory_order_relaxed);
            return;
        }
        // acq_rel: the final decrement must observe all writes of the other
        // holders before the block is recycled.
        if (rc.compare_exchange_weak(current, current - 1,
                                     std::memory_order_acq_rel,
                                     std::memory_order_relaxed)) {
            break;
        }
    }
    if (current == 1) {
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
