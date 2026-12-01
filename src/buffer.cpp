#include "netguard_ctl/buffer.hpp"

#include <sys/uio.h>

#include <algorithm>
#include <cerrno>
#include <cstring>

namespace netguard_ctl {

Buffer::Buffer(std::size_t initial_size)
    : buffer_(kCheapPrepend + initial_size),
      reader_index_(kCheapPrepend),
      writer_index_(kCheapPrepend) {}

void Buffer::retrieve(std::size_t len) noexcept {
    if (len < readableBytes()) {
        reader_index_ += len;
    } else {
        retrieveAll();
    }
}

void Buffer::retrieveUntil(const char* end) noexcept {
    const char* start = peek();
    if (end >= start && end <= beginWrite()) {
        retrieve(static_cast<std::size_t>(end - start));
    }
}

void Buffer::retrieveAll() noexcept {
    reader_index_ = kCheapPrepend;
    writer_index_ = kCheapPrepend;
}

std::string Buffer::retrieveAsString(std::size_t len) {
    const std::size_t n = std::min(len, readableBytes());
    std::string result(peek(), n);
    retrieve(n);
    return result;
}

std::string Buffer::retrieveAllAsString() {
    return retrieveAsString(readableBytes());
}

void Buffer::append(const void* data, std::size_t len) {
    if (len == 0) {
        return;
    }
    ensureWritableBytes(len);
    std::memcpy(beginWrite(), data, len);
    hasWritten(len);
}

void Buffer::ensureWritableBytes(std::size_t len) {
    if (writableBytes() < len) {
        makeSpace(len);
    }
}

void Buffer::makeSpace(std::size_t len) {
    if (writableBytes() + prependableBytes() < len + kCheapPrepend) {
        // Need to grow backing storage.
        const std::size_t readable = readableBytes();
        const std::size_t new_size = std::max(buffer_.size() * 2, writer_index_ + len);
        if (reader_index_ > kCheapPrepend && readable + len + kCheapPrepend <= buffer_.size()) {
            std::memmove(buffer_.data() + kCheapPrepend, buffer_.data() + reader_index_, readable);
            reader_index_ = kCheapPrepend;
            writer_index_ = reader_index_ + readable;
        } else {
            buffer_.resize(new_size);
        }
    } else {
        // Shift readable bytes to front to reclaim prependable space.
        const std::size_t readable = readableBytes();
        if (readable > 0) {
            std::memmove(buffer_.data() + kCheapPrepend, buffer_.data() + reader_index_, readable);
        }
        reader_index_ = kCheapPrepend;
        writer_index_ = reader_index_ + readable;
    }
}

const char* Buffer::findCRLF(const char* start) const noexcept {
    static constexpr char kCRLF[] = "\r\n";
    const char* begin = (start != nullptr && start >= peek() && start <= beginWrite()) ? start : peek();
    const char* end = beginWrite();
    const char* crlf = std::search(begin, end, kCRLF, kCRLF + 2);
    return crlf == end ? nullptr : crlf;
}

const char* Buffer::findDoubleCRLF() const noexcept {
    static constexpr char kDoubleCRLF[] = "\r\n\r\n";
    const char* begin = peek();
    const char* end = beginWrite();
    const char* found = std::search(begin, end, kDoubleCRLF, kDoubleCRLF + 4);
    return found == end ? nullptr : found;
}

namespace {

// Keep the 64 KiB stack scratch buffer in an out-of-line slow path so reads into
// already-sized Buffers avoid touching a 64 KiB stack frame (and ASan fake-stack slots).
[[gnu::noinline]] ssize_t readFdWithStackExtra(int fd,
                                               char* buf_write,
                                               std::size_t writable,
                                               std::size_t budget,
                                               Buffer* self,
                                               int* saved_errno) {
    char extra_buf[Buffer::kMaxReadvBytes];

    struct iovec vec[2];
    int iovcnt = 0;
    if (writable == 0) {
        vec[0].iov_base = extra_buf;
        vec[0].iov_len = budget;
        iovcnt = 1;
    } else {
        vec[0].iov_base = buf_write;
        vec[0].iov_len = writable;
        vec[1].iov_base = extra_buf;
        vec[1].iov_len = budget - writable;
        iovcnt = 2;
    }

    const ssize_t n = ::readv(fd, vec, iovcnt);
    if (n < 0) {
        if (saved_errno != nullptr) {
            *saved_errno = errno;
        }
        return n;
    }
    if (n == 0) {
        return 0;
    }

    const auto bytes = static_cast<std::size_t>(n);
    if (writable == 0) {
        self->append(extra_buf, bytes);
    } else if (bytes <= writable) {
        self->hasWritten(bytes);
    } else {
        self->hasWritten(writable);
        self->append(extra_buf, bytes - writable);
    }
    return n;
}

}  // namespace

ssize_t Buffer::readFd(int fd, std::size_t max_bytes, int* saved_errno) {
    const std::size_t budget = std::min(max_bytes, kMaxReadvBytes);
    if (budget == 0) {
        return 0;
    }

    const std::size_t writable = writableBytes();
    if (writable >= budget) {
        struct iovec vec {};
        vec.iov_base = beginWrite();
        vec.iov_len = budget;
        const ssize_t n = ::readv(fd, &vec, 1);
        if (n < 0) {
            if (saved_errno != nullptr) {
                *saved_errno = errno;
            }
            return n;
        }
        if (n > 0) {
            writer_index_ += static_cast<std::size_t>(n);
        }
        return n;
    }

    return readFdWithStackExtra(fd, beginWrite(), writable, budget, this, saved_errno);
}

}  // namespace netguard_ctl
