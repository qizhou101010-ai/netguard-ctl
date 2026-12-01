#include "netguard_ctl/http_codec.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <limits>

namespace netguard_ctl {

namespace {

bool containsNul(const char* data, std::size_t len) noexcept {
    return len > 0 && std::memchr(data, '\0', len) != nullptr;
}

std::string toLowerAscii(std::string_view sv) {
    std::string out;
    out.reserve(sv.size());
    for (unsigned char c : sv) {
        out.push_back(static_cast<char>(std::tolower(c)));
    }
    return out;
}

std::string_view trimOws(std::string_view sv) noexcept {
    while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t')) {
        sv.remove_prefix(1);
    }
    while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t')) {
        sv.remove_suffix(1);
    }
    return sv;
}

bool isValidMethod(std::string_view method) noexcept {
    return method == "GET" || method == "POST" || method == "HEAD" ||
           method == "PUT" || method == "DELETE" || method == "PATCH" ||
           method == "OPTIONS";
}

bool isValidHeaderName(std::string_view name) noexcept {
    if (name.empty()) {
        return false;
    }
    for (unsigned char c : name) {
        if (c <= 0x20 || c >= 0x7F || c == ':') {
            return false;
        }
    }
    return true;
}

}  // namespace

std::string HttpResponse::serialize(bool head_only) const {
    std::string out;
    out.reserve(128 + (head_only ? 0 : body.size()));
    out.append("HTTP/1.1 ");
    out.append(std::to_string(status_code));
    out.push_back(' ');
    out.append(reason);
    out.append("\r\nContent-Type: ");
    out.append(content_type);
    out.append("\r\nContent-Length: ");
    out.append(std::to_string(body.size()));
    out.append("\r\nConnection: ");
    out.append(keep_alive ? "keep-alive" : "close");
    out.append("\r\n\r\n");
    if (!head_only && !body.empty()) {
        out.append(body);
    }
    return out;
}

HttpResponse HttpResponse::makeError(int status_code, std::string reason, std::string body) {
    HttpResponse resp;
    resp.status_code = status_code;
    resp.reason = std::move(reason);
    resp.keep_alive = false;
    resp.body = std::move(body);
    return resp;
}

HttpParser::HttpParser(HttpCodecConfig config) : config_(config) {}

void HttpParser::reset() {
    state_ = State::kExpectRequestLine;
    error_status_ = 0;
    current_.reset();
    header_bytes_consumed_ = 0;
    has_host_ = false;
    has_content_length_ = false;
    saw_conn_close_ = false;
    saw_conn_keep_alive_ = false;
}

HttpParseStatus HttpParser::fail(int status_code) {
    error_status_ = status_code;
    return HttpParseStatus::kError;
}

bool HttpParser::parseRequestLine(std::string_view line) {
    const std::size_t sp1 = line.find(' ');
    if (sp1 == std::string_view::npos || sp1 == 0) {
        return false;
    }
    const std::size_t sp2 = line.find(' ', sp1 + 1);
    if (sp2 == std::string_view::npos || sp2 == sp1 + 1) {
        return false;
    }
    // Reject extra spaces in request line.
    if (line.find(' ', sp2 + 1) != std::string_view::npos) {
        return false;
    }

    const std::string_view method = line.substr(0, sp1);
    const std::string_view target = line.substr(sp1 + 1, sp2 - sp1 - 1);
    const std::string_view version = line.substr(sp2 + 1);

    if (!isValidMethod(method) || target.empty()) {
        return false;
    }
    if (version == "HTTP/1.1") {
        current_.version_major = 1;
        current_.version_minor = 1;
    } else if (version == "HTTP/1.0") {
        current_.version_major = 1;
        current_.version_minor = 0;
    } else {
        return false;
    }

    current_.method.assign(method);
    current_.target.assign(target);
    return true;
}

bool HttpParser::parseHeaderLine(std::string_view line) {
    // Reject obs-fold (header line starting with SP or HTAB).
    if (line.empty() || line[0] == ' ' || line[0] == '\t') {
        error_status_ = 400;
        return false;
    }

    const std::size_t colon = line.find(':');
    if (colon == std::string_view::npos) {
        error_status_ = 400;
        return false;
    }

    const std::string_view raw_name = line.substr(0, colon);
    if (!isValidHeaderName(raw_name)) {
        error_status_ = 400;
        return false;
    }

    const std::string name = toLowerAscii(raw_name);
    const std::string_view val = trimOws(line.substr(colon + 1));

    if (name == "transfer-encoding") {
        // Contract C5: Reject Transfer-Encoding (including chunked) with 400.
        error_status_ = 400;
        return false;
    }

    if (name == "content-length") {
        // Duplicate Content-Length -> 400.
        if (has_content_length_ || val.empty()) {
            error_status_ = 400;
            return false;
        }
        uint64_t parsed = 0;
        bool oversize = false;
        for (char ch : val) {
            if (ch < '0' || ch > '9') {
                error_status_ = 400;
                return false;
            }
            const uint64_t digit = static_cast<uint64_t>(ch - '0');
            if (!oversize) {
                if (parsed > (std::numeric_limits<uint64_t>::max() - digit) / 10ULL) {
                    oversize = true;
                } else {
                    parsed = parsed * 10ULL + digit;
                    if (parsed > config_.max_content_length) {
                        oversize = true;
                    }
                }
            }
        }
        if (oversize) {
            // Contract C5: Content-Length > 1MiB -> 413 immediately, NEVER reserve.
            error_status_ = 413;
            return false;
        }
        has_content_length_ = true;
        current_.content_length = static_cast<std::size_t>(parsed);
    } else if (name == "host") {
        if (has_host_ || val.empty()) {
            error_status_ = 400;
            return false;
        }
        has_host_ = true;
        current_.host.assign(val);
    } else if (name == "connection") {
        std::size_t pos = 0;
        while (pos < val.size()) {
            const std::size_t comma = val.find(',', pos);
            const std::string_view token =
                trimOws(comma == std::string_view::npos ? val.substr(pos)
                                                        : val.substr(pos, comma - pos));
            const std::string lower_tok = toLowerAscii(token);
            if (lower_tok == "close") {
                saw_conn_close_ = true;
            } else if (lower_tok == "keep-alive") {
                saw_conn_keep_alive_ = true;
            }
            if (comma == std::string_view::npos) {
                break;
            }
            pos = comma + 1;
        }
    }

    current_.headers.emplace_back(name, std::string(val));
    return true;
}

HttpParseStatus HttpParser::parse(Buffer* buf, HttpRequest* out_request) {
    if (buf == nullptr || out_request == nullptr) {
        return fail(400);
    }

    while (true) {
        if (state_ == State::kExpectRequestLine) {
            if (buf->readableBytes() == 0) {
                return HttpParseStatus::kIncomplete;
            }

            const char* crlf = buf->findCRLF();
            if (crlf == nullptr) {
                const std::size_t check_len =
                    std::min(buf->readableBytes(), config_.max_request_line_bytes + 2);
                if (containsNul(buf->peek(), check_len)) {
                    return fail(400);
                }
                if (buf->readableBytes() > config_.max_request_line_bytes) {
                    return fail(431);
                }
                return HttpParseStatus::kIncomplete;
            }

            const std::size_t line_len = static_cast<std::size_t>(crlf - buf->peek());
            if (containsNul(buf->peek(), line_len)) {
                return fail(400);
            }
            if (line_len > config_.max_request_line_bytes) {
                return fail(431);
            }
            if (header_bytes_consumed_ + line_len + 2 > config_.max_header_block_bytes) {
                return fail(431);
            }

            std::string_view line(buf->peek(), line_len);
            if (!parseRequestLine(line)) {
                return fail(400);
            }

            header_bytes_consumed_ += line_len + 2;
            buf->retrieve(line_len + 2);
            state_ = State::kExpectHeaders;
            continue;
        }

        if (state_ == State::kExpectHeaders) {
            if (buf->readableBytes() == 0) {
                return HttpParseStatus::kIncomplete;
            }

            const char* crlf = buf->findCRLF();
            if (crlf == nullptr) {
                const std::size_t remaining_budget =
                    config_.max_header_block_bytes >= header_bytes_consumed_
                        ? (config_.max_header_block_bytes - header_bytes_consumed_)
                        : 0;
                const std::size_t scan_len = std::min(buf->readableBytes(), remaining_budget + 1);
                if (containsNul(buf->peek(), scan_len)) {
                    return fail(400);
                }
                if (header_bytes_consumed_ + buf->readableBytes() > config_.max_header_block_bytes) {
                    return fail(431);
                }
                return HttpParseStatus::kIncomplete;
            }

            const std::size_t line_len = static_cast<std::size_t>(crlf - buf->peek());
            if (containsNul(buf->peek(), line_len)) {
                return fail(400);
            }
            if (header_bytes_consumed_ + line_len + 2 > config_.max_header_block_bytes) {
                return fail(431);
            }

            header_bytes_consumed_ += line_len + 2;

            if (line_len == 0) {
                // End of headers ("\r\n").
                buf->retrieve(2);

                // HTTP/1.1 requires Host header.
                if (current_.version_major == 1 && current_.version_minor == 1 && !has_host_) {
                    return fail(400);
                }

                if (current_.version_major == 1 && current_.version_minor == 1) {
                    current_.keep_alive = !saw_conn_close_;
                } else {
                    current_.keep_alive = saw_conn_keep_alive_ && !saw_conn_close_;
                }

                if (current_.content_length == 0) {
                    *out_request = std::move(current_);
                    reset();
                    return HttpParseStatus::kComplete;
                }

                state_ = State::kExpectBody;
                continue;
            }

            std::string_view line(buf->peek(), line_len);
            if (!parseHeaderLine(line)) {
                return HttpParseStatus::kError;
            }
            buf->retrieve(line_len + 2);
            continue;
        }

        if (state_ == State::kExpectBody) {
            if (buf->readableBytes() < current_.content_length) {
                return HttpParseStatus::kIncomplete;
            }
            current_.body.assign(buf->peek(), current_.content_length);
            buf->retrieve(current_.content_length);

            *out_request = std::move(current_);
            reset();
            return HttpParseStatus::kComplete;
        }
    }
}

}  // namespace netguard_ctl
