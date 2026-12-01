#pragma once

#include "netguard_ctl/buffer.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace netguard_ctl {

struct HttpCodecConfig {
    std::size_t max_request_line_bytes = 1024;      // 1 KiB
    std::size_t max_header_block_bytes = 8192;      // 8 KiB
    std::size_t max_content_length = 1024 * 1024;   // 1 MiB
};

struct HttpRequest {
    std::string method;
    std::string target;
    int version_major{1};
    int version_minor{1};
    bool keep_alive{true};
    std::string host;
    std::size_t content_length{0};
    std::vector<std::pair<std::string, std::string>> headers;
    std::string body;

    void reset() {
        method.clear();
        target.clear();
        version_major = 1;
        version_minor = 1;
        keep_alive = true;
        host.clear();
        content_length = 0;
        headers.clear();
        body.clear();
    }
};

struct HttpResponse {
    int status_code{200};
    std::string reason{"OK"};
    std::string content_type{"text/plain"};
    bool keep_alive{true};
    std::string body;

    [[nodiscard]] std::string serialize(bool head_only = false) const;
    static HttpResponse makeError(int status_code, std::string reason, std::string body = {});
};

enum class HttpParseStatus : uint8_t {
    kIncomplete = 0,
    kComplete = 1,
    kError = 2,
};

// Incremental HTTP/1.1 & HTTP/1.0 request state machine.
// Rejects:
//   - Request line > 1KiB (414 / 431)
//   - Header block > 8KiB (431)
//   - Content-Length > 1MiB (413, checked BEFORE any reserve)
//   - Duplicate Content-Length, Transfer-Encoding (chunked), missing Host in HTTP/1.1,
//     embedded NUL in headers, obs-fold lines (400)
class HttpParser {
public:
    explicit HttpParser(HttpCodecConfig config = {});

    HttpParseStatus parse(Buffer* buf, HttpRequest* out_request);

    [[nodiscard]] int errorStatusCode() const noexcept { return error_status_; }
    [[nodiscard]] bool inProgress() const noexcept { return state_ != State::kExpectRequestLine; }

    void reset();

private:
    enum class State : uint8_t {
        kExpectRequestLine = 0,
        kExpectHeaders = 1,
        kExpectBody = 2,
    };

    HttpParseStatus fail(int status_code);
    bool parseRequestLine(std::string_view line);
    bool parseHeaderLine(std::string_view line);

    HttpCodecConfig config_;
    State state_{State::kExpectRequestLine};
    int error_status_{0};

    HttpRequest current_;
    std::size_t header_bytes_consumed_{0};
    bool has_host_{false};
    bool has_content_length_{false};
    bool saw_conn_close_{false};
    bool saw_conn_keep_alive_{false};
};

}  // namespace netguard_ctl
