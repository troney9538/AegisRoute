#pragma once

#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <poll.h>
#include <string>

#include <fcntl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

namespace aegis::controller {

enum class TrustStatus {
    ready,
    unavailable,
    invalid_response
};

inline const char* trust_status_name(TrustStatus status) {
    switch (status) {
        case TrustStatus::ready: return "ready";
        case TrustStatus::unavailable: return "unavailable";
        case TrustStatus::invalid_response: return "invalid_response";
    }
    return "unknown";
}

inline TrustStatus query_trust_status(const std::string& path) {
    using Clock = std::chrono::steady_clock;
    const auto deadline = Clock::now() + std::chrono::seconds(3);

    if (path.empty() || path.size() >= sizeof(sockaddr_un::sun_path))
        return TrustStatus::unavailable;

    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC |
                           SOCK_NONBLOCK, 0);
    if (fd < 0)
        return TrustStatus::unavailable;

    struct SocketGuard {
        int fd;
        ~SocketGuard() { ::close(fd); }
    } guard{fd};

    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path, path.c_str(), path.size() + 1);

    auto wait_for = [&](short events) -> bool {
        while (true) {
            const auto now = Clock::now();
            if (now >= deadline)
                return false;

            auto remaining =
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    deadline - now).count();

            if (remaining < 1)
                remaining = 1;

            pollfd pfd{fd, events, 0};
            const int result =
                ::poll(&pfd, 1, static_cast<int>(remaining));

            if (result < 0 && errno == EINTR)
                continue;

            return result > 0 &&
                   (pfd.revents & events) != 0 &&
                   (pfd.revents & (POLLERR | POLLNVAL)) == 0;
        }
    };

    if (::connect(fd, reinterpret_cast<sockaddr*>(&address),
                  sizeof(address)) != 0) {
        if (errno != EINPROGRESS || !wait_for(POLLOUT))
            return TrustStatus::unavailable;

        int error = 0;
        socklen_t length = sizeof(error);
        if (::getsockopt(fd, SOL_SOCKET, SO_ERROR,
                         &error, &length) != 0 || error != 0)
            return TrustStatus::unavailable;
    }

    constexpr std::array<std::uint8_t, 12> request{
        0x41, 0x47, 0x54, 0x31, // AGT1
        0x01, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00
    };

    std::size_t sent = 0;
    while (sent < request.size()) {
        if (!wait_for(POLLOUT))
            return TrustStatus::unavailable;

        const auto count = ::send(
            fd, request.data() + sent,
            request.size() - sent, MSG_NOSIGNAL);

        if (count < 0 && (errno == EINTR ||
                          errno == EAGAIN ||
                          errno == EWOULDBLOCK))
            continue;

        if (count <= 0)
            return TrustStatus::unavailable;

        sent += static_cast<std::size_t>(count);
    }

    std::array<std::uint8_t, 12> response{};
    std::size_t received = 0;

    while (received < response.size()) {
        if (!wait_for(POLLIN))
            return TrustStatus::unavailable;

        const auto count = ::recv(
            fd, response.data() + received,
            response.size() - received, 0);

        if (count < 0 && (errno == EINTR ||
                          errno == EAGAIN ||
                          errno == EWOULDBLOCK))
            continue;

        if (count <= 0)
            return TrustStatus::unavailable;

        received += static_cast<std::size_t>(count);
    }

    constexpr std::array<std::uint8_t, 12> expected{
        0x41, 0x47, 0x52, 0x31, // AGR1
        0x01, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00
    };

    return response == expected
        ? TrustStatus::ready
        : TrustStatus::invalid_response;
}


inline TrustStatus query_service_status(const std::string& path) {
    using Clock = std::chrono::steady_clock;
    const auto deadline = Clock::now() + std::chrono::seconds(3);

    if (path.empty() || path.size() >= sizeof(sockaddr_un::sun_path))
        return TrustStatus::unavailable;

    const int fd = ::socket(
        AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);

    if (fd < 0)
        return TrustStatus::unavailable;

    struct Guard {
        int fd;
        ~Guard() { ::close(fd); }
    } guard{fd};

    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path, path.c_str(), path.size() + 1);

    auto wait_for = [&](short events) -> bool {
        while (Clock::now() < deadline) {
            const auto remaining =
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    deadline - Clock::now()).count();

            pollfd pfd{fd, events, 0};
            const int result = ::poll(
                &pfd, 1,
                static_cast<int>(remaining > 0 ? remaining : 1));

            if (result < 0 && errno == EINTR)
                continue;

            return result > 0 &&
                   (pfd.revents & events) != 0 &&
                   (pfd.revents & (POLLERR | POLLNVAL)) == 0;
        }
        return false;
    };

    if (::connect(fd, reinterpret_cast<sockaddr*>(&address),
                  sizeof(address)) != 0) {
        if (errno != EINPROGRESS || !wait_for(POLLOUT))
            return TrustStatus::unavailable;

        int error = 0;
        socklen_t length = sizeof(error);
        if (::getsockopt(fd, SOL_SOCKET, SO_ERROR,
                         &error, &length) != 0 || error != 0)
            return TrustStatus::unavailable;
    }

    constexpr std::array<std::uint8_t, 8> request{
        'A','G','S','1',1,1,0,0
    };
    constexpr std::array<std::uint8_t, 8> expected{
        'A','G','R','S',1,1,0,0
    };

    std::size_t sent = 0;
    while (sent < request.size()) {
        if (!wait_for(POLLOUT))
            return TrustStatus::unavailable;

        const auto n = ::send(
            fd, request.data() + sent,
            request.size() - sent, MSG_NOSIGNAL);

        if (n < 0 && (errno == EINTR ||
                      errno == EAGAIN ||
                      errno == EWOULDBLOCK))
            continue;

        if (n <= 0)
            return TrustStatus::unavailable;

        sent += static_cast<std::size_t>(n);
    }

    // The service requires EOF before replying to the status request.
    if (::shutdown(fd, SHUT_WR) != 0)
        return TrustStatus::unavailable;

    std::array<std::uint8_t, 8> response{};
    std::size_t received = 0;

    while (received < response.size()) {
        if (!wait_for(POLLIN))
            return TrustStatus::unavailable;

        const auto n = ::recv(
            fd, response.data() + received,
            response.size() - received, 0);

        if (n < 0 && (errno == EINTR ||
                      errno == EAGAIN ||
                      errno == EWOULDBLOCK))
            continue;

        if (n <= 0)
            return TrustStatus::unavailable;

        received += static_cast<std::size_t>(n);
    }

    return response == expected
        ? TrustStatus::ready
        : TrustStatus::invalid_response;
}

} // namespace aegis::controller
