#include "netguard_ctl/binary_codec.hpp"

#include <cstring>

namespace netguard_ctl {

namespace {

inline uint16_t readU16LE(const uint8_t* p) noexcept {
    return static_cast<uint16_t>(p[0]) |
           static_cast<uint16_t>(static_cast<uint16_t>(p[1]) << 8U);
}

inline uint32_t readU32LE(const uint8_t* p) noexcept {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8U) |
           (static_cast<uint32_t>(p[2]) << 16U) |
           (static_cast<uint32_t>(p[3]) << 24U);
}

inline void writeU16LE(char* p, uint16_t v) noexcept {
    p[0] = static_cast<char>(v & 0xFFU);
    p[1] = static_cast<char>((v >> 8U) & 0xFFU);
}

inline void writeU32LE(char* p, uint32_t v) noexcept {
    p[0] = static_cast<char>(v & 0xFFU);
    p[1] = static_cast<char>((v >> 8U) & 0xFFU);
    p[2] = static_cast<char>((v >> 16U) & 0xFFU);
    p[3] = static_cast<char>((v >> 24U) & 0xFFU);
}

}  // namespace

BinaryParseResult parseBinaryFrame(Buffer* buf,
                                   const BinaryCodecConfig& config,
                                   BinaryFrame* out_frame) {
    if (buf == nullptr || out_frame == nullptr) {
        return BinaryParseResult::kProtocolError;
    }

    if (buf->readableBytes() < BinaryCodecConfig::kHeaderLen) {
        return BinaryParseResult::kIncomplete;
    }

    const auto* raw = reinterpret_cast<const uint8_t*>(buf->peek());
    if (std::memcmp(raw, "NG01", 4) != 0) {
        return BinaryParseResult::kProtocolError;
    }

    const uint32_t payload_len = readU32LE(raw + 4);
    const uint16_t type = readU16LE(raw + 8);
    const uint16_t flags = readU16LE(raw + 10);

    // Contract C5: Validate flags and payload_len BEFORE any allocation/reserve.
    if (flags != 0) {
        return BinaryParseResult::kProtocolError;
    }
    if (payload_len > config.max_payload_len) {
        return BinaryParseResult::kProtocolError;
    }
    if (config.reject_empty_payload && payload_len == 0) {
        return BinaryParseResult::kProtocolError;
    }

    const std::size_t total_len = BinaryCodecConfig::kHeaderLen + static_cast<std::size_t>(payload_len);
    if (buf->readableBytes() < total_len) {
        return BinaryParseResult::kIncomplete;
    }

    out_frame->type = type;
    out_frame->flags = flags;
    out_frame->payload.assign(buf->peek() + BinaryCodecConfig::kHeaderLen, payload_len);
    buf->retrieve(total_len);
    return BinaryParseResult::kComplete;
}

std::string encodeBinaryFrame(uint16_t type, uint16_t flags, std::string_view payload) {
    std::string out;
    out.resize(BinaryCodecConfig::kHeaderLen + payload.size());
    std::memcpy(out.data(), "NG01", 4);
    writeU32LE(out.data() + 4, static_cast<uint32_t>(payload.size()));
    writeU16LE(out.data() + 8, type);
    writeU16LE(out.data() + 10, flags);
    if (!payload.empty()) {
        std::memcpy(out.data() + BinaryCodecConfig::kHeaderLen, payload.data(), payload.size());
    }
    return out;
}

}  // namespace netguard_ctl
