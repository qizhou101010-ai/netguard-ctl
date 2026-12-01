#pragma once

#include <sys/types.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace netguard_ctl {

// Application-level contiguous byte buffer with readv stack spill (64KiB).
// - Starts compact (1KiB) so 10k idle connections do not blow RSS.
// - Single readv call submits at most kMaxReadvBytes (64KiB) across buffer + stack extraBuf.
class Buffer {
public:
    static constexpr std::size_t kCheapPrepend = 8;
    static constexpr std::size_t kInitialSize = 1024;
    static constexpr std::size_t kMaxReadvBytes = 65536;

    explicit Buffer(std::size_t initial_size = kInitialSize);

    [[nodiscard]] std::size_t readableBytes() const noexcept {
        return writer_index_ - reader_index_;
    }

    [[nodiscard]] std::size_t writableBytes() const noexcept {
        return buffer_.size() - writer_index_;
    }

    [[nodiscard]] std::size_t prependableBytes() const noexcept {
        return reader_index_;
    }

    [[nodiscard]] const char* peek() const noexcept {
        return buffer_.data() + reader_index_;
    }

    [[nodiscard]] std::string_view readableView() const noexcept {
        return std::string_view(peek(), readableBytes());
    }

    [[nodiscard]] char* beginWrite() noexcept {
        return buffer_.data() + writer_index_;
    }

    [[nodiscard]] const char* beginWrite() const noexcept {
        return buffer_.data() + writer_index_;
    }

    void hasWritten(std::size_t len) noexcept {
        writer_index_ += len;
    }

    void retrieve(std::size_t len) noexcept;
    void retrieveUntil(const char* end) noexcept;
    void retrieveAll() noexcept;
    std::string retrieveAsString(std::size_t len);
    std::string retrieveAllAsString();

    void append(const void* data, std::size_t len);
    void append(std::string_view sv) { append(sv.data(), sv.size()); }

    void ensureWritableBytes(std::size_t len);

    // Search for "\r\n" or "\r\n\r\n" within readable range; returns nullptr if not found.
    [[nodiscard]] const char* findCRLF(const char* start = nullptr) const noexcept;
    [[nodiscard]] const char* findDoubleCRLF() const noexcept;

    // Reads at most min(max_bytes, kMaxReadvBytes) from fd using readv with a 64KiB stack buffer.
    ssize_t readFd(int fd, std::size_t max_bytes, int* saved_errno);

    [[nodiscard]] std::size_t capacity() const noexcept { return buffer_.capacity(); }

private:
    void makeSpace(std::size_t len);

    std::vector<char> buffer_;
    std::size_t reader_index_;
    std::size_t writer_index_;
};

}  // namespace netguard_ctl
