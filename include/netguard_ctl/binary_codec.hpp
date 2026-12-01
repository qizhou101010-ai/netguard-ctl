#pragma once

#include "netguard_ctl/buffer.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace netguard_ctl {

struct BinaryCodecConfig {
    static constexpr std::size_t kHeaderLen = 12;
    static constexpr uint32_t kDefaultMaxPayloadLen = 256 * 1024;  // 256 KiB

    uint32_t max_payload_len = kDefaultMaxPayloadLen;
    bool reject_empty_payload = false;
};

struct BinaryFrame {
    static constexpr uint16_t kTypeEchoRequest = 1;
    static constexpr uint16_t kTypeEchoResponse = 2;
    static constexpr uint16_t kTypeAlertIngest = 3;
    static constexpr uint16_t kTypePolicyAck = 4;

    uint16_t type{0};
    uint16_t flags{0};
    std::string payload;
};

enum class BinaryParseResult : uint8_t {
    kIncomplete = 0,
    kComplete = 1,
    kProtocolError = 2,
};

// Parses one NG01 frame from buf.
// Wire format (12-byte header):
//   [0..3]  magic "NG01"
//   [4..7]  u32le payload_len (checked <= max_payload_len BEFORE any allocation)
//   [8..9]  u16le type
//   [10..11] u16le flags (must be 0)
BinaryParseResult parseBinaryFrame(Buffer* buf,
                                   const BinaryCodecConfig& config,
                                   BinaryFrame* out_frame);

// Encodes an NG01 binary frame into wire bytes.
std::string encodeBinaryFrame(uint16_t type, uint16_t flags, std::string_view payload);

}  // namespace netguard_ctl
