#pragma once

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace netguard_ctl {

// Sharded preallocated fixed-slot circular byte-arena ring buffer.
//
// Designed for Multi-Reactor control-plane ingestion (POST /api/v1/allowlist and
// binary type=3 alert ingestion):
//   - One cache-line-padded shard per I/O Reactor thread -> zero cross-Reactor lock
//     contention or cache-line bouncing on the write hot path.
//   - Slot metadata and contiguous byte arena are preallocated once at construction.
//   - push() performs O(1) oldest-slot eviction and 1-2 contiguous std::memcpy() calls
//     with zero heap allocations and zero std::vector::erase(begin).
//   - snapshotJsonArray() / snapshotEntries() lock one shard at a time ONLY to copy
//     live raw bytes into pre-reserved caller buffers (zero heap allocation inside the
//     lock), then sort and concatenate strings completely outside all locks.
class ShardedFixedRing {
public:
    ShardedFixedRing(std::size_t num_shards,
                     std::size_t total_slots,
                     std::size_t total_bytes,
                     std::size_t min_bytes_per_shard = 256 * 1024)
        : total_slots_cap_(std::max<std::size_t>(1, total_slots)) {
        const std::size_t n = std::max<std::size_t>(1, num_shards);
        const std::size_t slots_per_shard =
            std::max<std::size_t>(1, (total_slots_cap_ + n - 1) / n);
        const std::size_t bytes_per_shard = std::max<std::size_t>(
            std::max<std::size_t>(1, min_bytes_per_shard),
            (std::max<std::size_t>(1, total_bytes) + n - 1) / n);

        shards_.reserve(n);
        for (std::size_t i = 0; i < n; ++i) {
            shards_.push_back(std::make_unique<Shard>(slots_per_shard, bytes_per_shard));
        }
    }

    ShardedFixedRing(const ShardedFixedRing&) = delete;
    ShardedFixedRing& operator=(const ShardedFixedRing&) = delete;

    // Hot path: called exclusively on the owning I/O Reactor's shard.
    // Zero heap allocation, O(1) eviction + memcpy, zero cross-shard contention.
    void push(std::size_t shard_id, std::string_view payload, uint64_t timestamp_ns = 0) noexcept {
        if (payload.empty() || shards_.empty()) {
            return;
        }
        Shard& s = *shards_[shard_id % shards_.size()];
        const std::size_t len = std::min(payload.size(), s.arena_bytes);

        std::lock_guard<std::mutex> lk(s.mu);

        if (s.count == s.max_slots) {
            s.used_bytes -= s.slots[s.head_slot].len;
            s.head_slot = (s.head_slot + 1 == s.max_slots) ? 0 : (s.head_slot + 1);
            --s.count;
        }
        while (s.count > 0 && s.used_bytes + len > s.arena_bytes) {
            s.used_bytes -= s.slots[s.head_slot].len;
            s.head_slot = (s.head_slot + 1 == s.max_slots) ? 0 : (s.head_slot + 1);
            --s.count;
        }

        const std::size_t first = std::min(len, s.arena_bytes - s.write_pos);
        std::memcpy(s.arena.data() + s.write_pos, payload.data(), first);
        if (first < len) {
            std::memcpy(s.arena.data(), payload.data() + first, len - first);
        }

        s.slots[s.tail_slot] = SlotMeta{
            timestamp_ns,
            ++s.local_seq,
            static_cast<uint32_t>(s.write_pos),
            static_cast<uint32_t>(len),
        };
        s.tail_slot = (s.tail_slot + 1 == s.max_slots) ? 0 : (s.tail_slot + 1);
        ++s.count;

        s.write_pos += len;
        if (s.write_pos >= s.arena_bytes) {
            s.write_pos -= s.arena_bytes;
        }
        s.used_bytes += len;

        s.count_hint.store(s.count, std::memory_order_release);
        s.bytes_hint.store(s.used_bytes, std::memory_order_release);
        if (!s.ever_written) {
            s.ever_written = true;
            has_any_.store(true, std::memory_order_release);
        }
    }

    // Cold/management read path: captures per-shard snapshots without allocating or
    // formatting inside any lock, then sorts and builds the JSON array outside all locks.
    [[nodiscard]] std::string snapshotJsonArray() const {
        if (!has_any_.load(std::memory_order_acquire)) {
            return "[]\n";
        }

        SnapshotBundle bundle = captureAllShards();
        if (bundle.refs.empty()) {
            return "[]\n";
        }

        const std::size_t total = bundle.refs.size();
        const std::size_t start = (total > total_slots_cap_) ? (total - total_slots_cap_) : 0;
        const std::size_t kept = total - start;

        std::size_t exact_bytes = 0;
        for (std::size_t i = start; i < total; ++i) {
            exact_bytes += bundle.refs[i].len;
        }

        std::string out;
        out.reserve(exact_bytes + kept + 3);
        out.push_back('[');
        for (std::size_t i = start; i < total; ++i) {
            if (i > start) {
                out.push_back(',');
            }
            const EntryRef& ref = bundle.refs[i];
            const uint8_t* base = bundle.shards[ref.shard_id].bytes.data() + ref.offset;
            out.append(reinterpret_cast<const char*>(base), ref.len);
        }
        out.append("]\n");
        return out;
    }

    [[nodiscard]] std::vector<std::string> snapshotEntries() const {
        if (!has_any_.load(std::memory_order_acquire)) {
            return {};
        }

        SnapshotBundle bundle = captureAllShards();
        if (bundle.refs.empty()) {
            return {};
        }

        const std::size_t total = bundle.refs.size();
        const std::size_t start = (total > total_slots_cap_) ? (total - total_slots_cap_) : 0;
        std::vector<std::string> result;
        result.reserve(total - start);
        for (std::size_t i = start; i < total; ++i) {
            const EntryRef& ref = bundle.refs[i];
            const uint8_t* base = bundle.shards[ref.shard_id].bytes.data() + ref.offset;
            result.emplace_back(reinterpret_cast<const char*>(base), ref.len);
        }
        return result;
    }

    [[nodiscard]] std::size_t shardCount() const noexcept { return shards_.size(); }
    [[nodiscard]] std::size_t totalSlotsCap() const noexcept { return total_slots_cap_; }
    [[nodiscard]] std::size_t shardMaxSlots(std::size_t sid = 0) const noexcept {
        return shards_.empty() ? 0 : shards_[sid % shards_.size()]->max_slots;
    }
    [[nodiscard]] std::size_t shardArenaBytes(std::size_t sid = 0) const noexcept {
        return shards_.empty() ? 0 : shards_[sid % shards_.size()]->arena_bytes;
    }
    [[nodiscard]] std::size_t approximateCount() const noexcept {
        std::size_t sum = 0;
        for (const auto& sp : shards_) {
            sum += sp->count_hint.load(std::memory_order_acquire);
        }
        return std::min(sum, total_slots_cap_);
    }

private:
    struct SlotMeta {
        uint64_t timestamp_ns{0};
        uint64_t local_seq{0};
        uint32_t offset{0};
        uint32_t len{0};
    };

    struct alignas(64) Shard {
        Shard(std::size_t slots_cap, std::size_t arena_cap)
            : max_slots(slots_cap),
              arena_bytes(arena_cap),
              slots(slots_cap),
              arena(arena_cap, 0) {}

        mutable std::mutex mu;
        const std::size_t max_slots;
        const std::size_t arena_bytes;
        std::vector<SlotMeta> slots;
        std::vector<uint8_t> arena;
        std::size_t head_slot{0};
        std::size_t tail_slot{0};
        std::size_t count{0};
        std::size_t write_pos{0};
        std::size_t used_bytes{0};
        uint64_t local_seq{0};
        bool ever_written{false};
        std::atomic<std::size_t> count_hint{0};
        std::atomic<std::size_t> bytes_hint{0};
    };

    struct CapturedShard {
        std::vector<SlotMeta> metas;
        std::vector<uint8_t> bytes;
        std::size_t bytes_len{0};
    };

    struct EntryRef {
        uint64_t timestamp_ns{0};
        uint64_t local_seq{0};
        std::size_t shard_id{0};
        uint32_t offset{0};
        uint32_t len{0};
    };

    struct SnapshotBundle {
        std::vector<CapturedShard> shards;
        std::vector<EntryRef> refs;
    };

    [[nodiscard]] SnapshotBundle captureAllShards() const {
        SnapshotBundle bundle;
        bundle.shards.resize(shards_.size());
        std::size_t total_entries = 0;

        for (std::size_t sid = 0; sid < shards_.size(); ++sid) {
            const Shard& s = *shards_[sid];
            const std::size_t hint_c = s.count_hint.load(std::memory_order_acquire);
            if (hint_c == 0) {
                continue;
            }

            std::size_t cap_slots = hint_c;
            std::size_t cap_bytes =
                std::max<std::size_t>(s.bytes_hint.load(std::memory_order_acquire), 64);
            CapturedShard& cap = bundle.shards[sid];

            while (true) {
                // Allocate strictly outside s.mu.
                if (cap.metas.capacity() < cap_slots) {
                    cap.metas.reserve(cap_slots);
                }
                if (cap.bytes.size() < cap_bytes) {
                    cap.bytes.resize(cap_bytes);
                }
                cap.metas.clear();
                cap.bytes_len = 0;

                std::unique_lock<std::mutex> lk(s.mu);
                if (s.count == 0) {
                    break;
                }
                if (s.count > cap.metas.capacity() || s.used_bytes > cap.bytes.size()) {
                    cap_slots = s.max_slots;
                    cap_bytes = s.arena_bytes;
                    lk.unlock();
                    continue;
                }

                // Inside s.mu: zero heap allocations, 1-2 contiguous memcpy()s.
                const std::size_t live_bytes = s.used_bytes;
                const std::size_t read_pos = s.slots[s.head_slot].offset;
                const std::size_t first = std::min(live_bytes, s.arena_bytes - read_pos);
                std::memcpy(cap.bytes.data(), s.arena.data() + read_pos, first);
                if (first < live_bytes) {
                    std::memcpy(cap.bytes.data() + first, s.arena.data(), live_bytes - first);
                }
                cap.bytes_len = live_bytes;

                uint32_t linear_off = 0;
                for (std::size_t i = 0; i < s.count; ++i) {
                    std::size_t idx = s.head_slot + i;
                    if (idx >= s.max_slots) {
                        idx -= s.max_slots;
                    }
                    const SlotMeta& sm = s.slots[idx];
                    cap.metas.push_back(SlotMeta{sm.timestamp_ns, sm.local_seq, linear_off, sm.len});
                    linear_off += sm.len;
                }
                break;
            }
            total_entries += cap.metas.size();
        }

        // All locks are now released. Merge and order descriptors lock-free.
        bundle.refs.reserve(total_entries);
        for (std::size_t sid = 0; sid < bundle.shards.size(); ++sid) {
            for (const SlotMeta& sm : bundle.shards[sid].metas) {
                bundle.refs.push_back(EntryRef{sm.timestamp_ns, sm.local_seq, sid, sm.offset, sm.len});
            }
        }
        if (shards_.size() > 1 && bundle.refs.size() > 1) {
            std::sort(bundle.refs.begin(), bundle.refs.end(), [](const EntryRef& a, const EntryRef& b) {
                if (a.timestamp_ns != b.timestamp_ns) {
                    return a.timestamp_ns < b.timestamp_ns;
                }
                if (a.shard_id != b.shard_id) {
                    return a.shard_id < b.shard_id;
                }
                return a.local_seq < b.local_seq;
            });
        }
        return bundle;
    }

    const std::size_t total_slots_cap_;
    std::vector<std::unique_ptr<Shard>> shards_;
    alignas(64) std::atomic<bool> has_any_{false};
};

}  // namespace netguard_ctl
