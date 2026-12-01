#pragma once

#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <functional>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>

namespace netguard_ctl::test {

inline bool waitUntil(const std::function<bool()>& pred,
                      std::chrono::milliseconds timeout = std::chrono::milliseconds(2000),
                      std::chrono::milliseconds step = std::chrono::milliseconds(2)) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred()) {
            return true;
        }
        std::this_thread::sleep_for(step);
    }
    return pred();
}

inline int connectBlocking(uint16_t port,
                           const char* ip = "127.0.0.1",
                           int sndbuf = 0,
                           int rcvbuf = 0) {
    int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }
    int nodelay = 1;
    ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
    if (sndbuf > 0) {
        ::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
    }
    if (rcvbuf > 0) {
        ::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    }

    struct sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    ::inet_pton(AF_INET, ip, &addr.sin_addr);

    if (::connect(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) < 0) {
        ::close(fd);
        return -1;
    }
    return fd;
}

inline int connectNonBlocking(uint16_t port, const char* ip = "127.0.0.1") {
    int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }
    struct sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    ::inet_pton(AF_INET, ip, &addr.sin_addr);

    int rc = ::connect(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr));
    if (rc < 0 && errno != EINPROGRESS) {
        ::close(fd);
        return -1;
    }
    return fd;
}

inline bool waitWritable(int fd, int timeout_ms = 2000) {
    struct pollfd pfd {};
    pfd.fd = fd;
    pfd.events = POLLOUT;
    int rc = ::poll(&pfd, 1, timeout_ms);
    if (rc <= 0) {
        return false;
    }
    int err = 0;
    socklen_t len = sizeof(err);
    if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) < 0 || err != 0) {
        return false;
    }
    return true;
}

inline bool sendAllBytes(int fd, const void* data, std::size_t len, int timeout_ms = 2000) {
    const auto* p = static_cast<const char*>(data);
    std::size_t off = 0;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (off < len) {
        ssize_t n = ::send(fd, p + off, len - off, MSG_NOSIGNAL);
        if (n > 0) {
            off += static_cast<std::size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            auto now = std::chrono::steady_clock::now();
            if (now >= deadline) {
                return false;
            }
            int rem = static_cast<int>(
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
            struct pollfd pfd {fd, POLLOUT, 0};
            if (::poll(&pfd, 1, std::max(1, rem)) <= 0) {
                return false;
            }
            continue;
        }
        return false;
    }
    return true;
}

inline bool sendAll(int fd, std::string_view sv, int timeout_ms = 2000) {
    return sendAllBytes(fd, sv.data(), sv.size(), timeout_ms);
}

inline bool recvExact(int fd, std::string* out, std::size_t n_bytes, int timeout_ms = 2000) {
    out->clear();
    out->reserve(n_bytes);
    char tmp[16384];
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (out->size() < n_bytes) {
        auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            return false;
        }
        int rem = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
        struct pollfd pfd {fd, POLLIN, 0};
        int prc = ::poll(&pfd, 1, std::max(1, rem));
        if (prc <= 0) {
            if (prc < 0 && errno == EINTR) {
                continue;
            }
            return false;
        }
        std::size_t need = std::min(sizeof(tmp), n_bytes - out->size());
        ssize_t r = ::recv(fd, tmp, need, 0);
        if (r > 0) {
            out->append(tmp, static_cast<std::size_t>(r));
            int quickack = 1;
            ::setsockopt(fd, IPPROTO_TCP, TCP_QUICKACK, &quickack, sizeof(quickack));
        } else if (r == 0) {
            return false;
        } else if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) {
            return false;
        }
    }
    return true;
}

inline std::string recvUntilEof(int fd, int timeout_ms = 2000, bool* saw_eof = nullptr) {
    std::string out;
    if (saw_eof) {
        *saw_eof = false;
    }
    char tmp[16384];
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (true) {
        auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            break;
        }
        int rem = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
        struct pollfd pfd {fd, POLLIN, 0};
        int prc = ::poll(&pfd, 1, std::max(1, rem));
        if (prc <= 0) {
            if (prc < 0 && errno == EINTR) {
                continue;
            }
            break;
        }
        ssize_t r = ::recv(fd, tmp, sizeof(tmp), 0);
        if (r > 0) {
            out.append(tmp, static_cast<std::size_t>(r));
            int quickack = 1;
            ::setsockopt(fd, IPPROTO_TCP, TCP_QUICKACK, &quickack, sizeof(quickack));
        } else if (r == 0) {
            if (saw_eof) {
                *saw_eof = true;
            }
            break;
        } else if (errno == ECONNRESET) {
            if (saw_eof) {
                *saw_eof = true;
            }
            break;
        } else if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) {
            break;
        }
    }
    return out;
}

inline bool waitForEof(int fd, int timeout_ms = 2000) {
    char buf[64];
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (true) {
        auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            return false;
        }
        int rem = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
        struct pollfd pfd {fd, POLLIN, 0};
        int prc = ::poll(&pfd, 1, std::max(1, rem));
        if (prc <= 0) {
            if (prc < 0 && errno == EINTR) {
                continue;
            }
            return false;
        }
        ssize_t r = ::recv(fd, buf, sizeof(buf), 0);
        if (r == 0) {
            return true;
        }
        if (r < 0 && errno == ECONNRESET) {
            return true;
        }
        if (r > 0) {
            continue;
        }
        if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) {
            return false;
        }
    }
}

inline int countOpenFds() {
    DIR* dir = ::opendir("/proc/self/fd");
    if (!dir) {
        return -1;
    }
    int count = 0;
    while (struct dirent* ent = ::readdir(dir)) {
        if (ent->d_name[0] == '.') {
            continue;
        }
        ++count;
    }
    ::closedir(dir);
    return count - 1;  // exclude opendir's own fd
}

inline int highestOpenFd() {
    DIR* dir = ::opendir("/proc/self/fd");
    if (!dir) {
        return 64;
    }
    int highest = 3;
    while (struct dirent* ent = ::readdir(dir)) {
        if (ent->d_name[0] == '.') {
            continue;
        }
        int fd = std::atoi(ent->d_name);
        if (fd > highest) {
            highest = fd;
        }
    }
    ::closedir(dir);
    return highest;
}

// Read VmRSS in KiB from /proc/self/status.
inline uint64_t readVmRssKiB() {
    std::ifstream ifs("/proc/self/status");
    std::string line;
    while (std::getline(ifs, line)) {
        if (line.rfind("VmRSS:", 0) == 0) {
            std::istringstream iss(line.substr(6));
            uint64_t kb = 0;
            iss >> kb;
            return kb;
        }
    }
    return 0;
}

}  // namespace netguard_ctl::test
