#pragma once

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <limits>

namespace netguard_ctl {

// High Dynamic Range latency histogram (3 significant digits, 1us to 10s).
// - Zero dynamic allocation on the hot path; fixed 16384 uint64_t counters (~128 KiB).
// - Sub-bucket half count = 1024 (> 10^3), guaranteeing <= 0.1% quantization error.
// - Bucket 0 covers [0, 2047] at 1us resolution; bucket b >= 1 covers [1024<<b, 2048<<b).
class HdrHistogram {
public:
    static constexpr uint64_t kMinTrackableUs = 1;
    static constexpr uint64_t kMaxTrackableUs = 10'000'000ULL;  // 10s
    static constexpr std::size_t kSubBucketHalfCount = 1024;
    static constexpr std::size_t kSubBucketCount = 2048;
    static constexpr std::size_t kBucketCount = 15;  // covers up to 16,777,215 us
    static constexpr std::size_t kTotalSlots = (kBucketCount + 1) * kSubBucketHalfCount;

    HdrHistogram() noexcept { reset(); }

    void reset() noexcept {
        counts_.fill(0);
        total_count_ = 0;
        min_value_ = std::numeric_limits<uint64_t>::max();
        max_value_ = 0;
    }

    void record(uint64_t value_us) noexcept {
        if (value_us > kMaxTrackableUs) {
            value_us = kMaxTrackableUs;
        }
        const std::size_t idx = valueToIndex(value_us);
        counts_[idx] += 1;
        total_count_ += 1;
        if (value_us < min_value_) {
            min_value_ = value_us;
        }
        if (value_us > max_value_) {
            max_value_ = value_us;
        }
    }

    void merge(const HdrHistogram& other) noexcept {
        if (other.total_count_ == 0) {
            return;
        }
        for (std::size_t i = 0; i < kTotalSlots; ++i) {
            counts_[i] += other.counts_[i];
        }
        total_count_ += other.total_count_;
        if (other.min_value_ < min_value_) {
            min_value_ = other.min_value_;
        }
        if (other.max_value_ > max_value_) {
            max_value_ = other.max_value_;
        }
    }

    [[nodiscard]] uint64_t totalCount() const noexcept { return total_count_; }
    [[nodiscard]] uint64_t minValue() const noexcept { return total_count_ == 0 ? 0 : min_value_; }
    [[nodiscard]] uint64_t maxValue() const noexcept { return max_value_; }

    // p in [0.0, 100.0], e.g. 50.0, 95.0, 99.0, 99.9.
    [[nodiscard]] uint64_t percentile(double p) const noexcept {
        if (total_count_ == 0) {
            return 0;
        }
        if (p <= 0.0) {
            return min_value_;
        }
        if (p >= 100.0) {
            return max_value_;
        }
        uint64_t target = static_cast<uint64_t>(
            std::ceil((p / 100.0) * static_cast<double>(total_count_)));
        if (target == 0) {
            target = 1;
        }
        uint64_t cumulative = 0;
        for (std::size_t i = 0; i < kTotalSlots; ++i) {
            cumulative += counts_[i];
            if (cumulative >= target) {
                const uint64_t high_val = indexToHighestEquivalentValue(i);
                return std::min(high_val, max_value_);
            }
        }
        return max_value_;
    }

private:
    static std::size_t valueToIndex(uint64_t v) noexcept {
        if (v < kSubBucketCount) {
            return static_cast<std::size_t>(v);
        }
        const unsigned msb = 63U - static_cast<unsigned>(__builtin_clzll(v));
        const std::size_t bucket = static_cast<std::size_t>(msb - 10U);
        const std::size_t sub = static_cast<std::size_t>((v >> bucket) & (kSubBucketHalfCount - 1));
        const std::size_t idx = (bucket + 1) * kSubBucketHalfCount + sub;
        return idx < kTotalSlots ? idx : (kTotalSlots - 1);
    }

    static uint64_t indexToHighestEquivalentValue(std::size_t idx) noexcept {
        if (idx < kSubBucketCount) {
            return static_cast<uint64_t>(idx);
        }
        const std::size_t bucket = (idx / kSubBucketHalfCount) - 1;
        const std::size_t sub = idx % kSubBucketHalfCount;
        const uint64_t low = (static_cast<uint64_t>(kSubBucketHalfCount) + sub) << bucket;
        const uint64_t step = 1ULL << bucket;
        return low + step - 1;
    }

    std::array<uint64_t, kTotalSlots> counts_{};
    uint64_t total_count_{0};
    uint64_t min_value_{std::numeric_limits<uint64_t>::max()};
    uint64_t max_value_{0};
};

}  // namespace netguard_ctl
