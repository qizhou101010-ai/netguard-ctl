#pragma once

#include <atomic>
#include <cstddef>
#include <stdexcept>
#include <type_traits>
#include <vector>

namespace netguard_ctl {

// Strictly single-producer, single-consumer (SPSC) bounded ring buffer.
// Reused verbatim from netguard-dpi (02) with cache-line separated head_/tail_
// and explicit release/acquire ordering for ARM64 weak memory model correctness.
template <typename T>
class SpscQueue {
    static_assert(std::is_trivially_copyable_v<T>,
                  "SpscQueue element T must be trivially copyable (POD)");

public:
    // capacity must be a power of 2 >= 2. Usable slots = capacity - 1.
    explicit SpscQueue(std::size_t capacity)
        : buffer_(capacity), mask_(capacity - 1) {
        if (capacity < 2 || (capacity & (capacity - 1)) != 0) {
            throw std::invalid_argument("SpscQueue capacity must be a power of 2 >= 2");
        }
    }

    SpscQueue(const SpscQueue&) = delete;
    SpscQueue& operator=(const SpscQueue&) = delete;

    // Producer-only. Returns false immediately when full (non-blocking).
    [[nodiscard]] bool try_push(const T& item) noexcept {
        const std::size_t h = head_.load(std::memory_order_relaxed);
        const std::size_t next = (h + 1) & mask_;
        if (next == tail_.load(std::memory_order_acquire)) {
            return false;
        }
        buffer_[h] = item;
        head_.store(next, std::memory_order_release);
        return true;
    }

    // Consumer-only. Returns false immediately when empty.
    [[nodiscard]] bool try_pop(T& out) noexcept {
        const std::size_t t = tail_.load(std::memory_order_relaxed);
        if (t == head_.load(std::memory_order_acquire)) {
            return false;
        }
        out = buffer_[t];
        tail_.store((t + 1) & mask_, std::memory_order_release);
        return true;
    }

    [[nodiscard]] bool empty() const noexcept {
        return head_.load(std::memory_order_acquire) ==
               tail_.load(std::memory_order_acquire);
    }

    [[nodiscard]] std::size_t usable_capacity() const noexcept {
        return mask_;
    }

private:
    std::vector<T> buffer_;
    const std::size_t mask_;

    alignas(64) std::atomic<std::size_t> head_{0};
    alignas(64) std::atomic<std::size_t> tail_{0};
};

}  // namespace netguard_ctl
