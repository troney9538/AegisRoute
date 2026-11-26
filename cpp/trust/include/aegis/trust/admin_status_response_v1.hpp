#pragma once

#include <array>
#include <chrono>
#include <cerrno>
#include <cstdint>
#include <limits>
#include <poll.h>
#include <sys/socket.h>

namespace aegis::trust {

enum class AdminResponseCodeV1 : std::uint8_t {
    status_ready = 1,
    mutation_disabled = 2
};

enum class AdminWriteResultV1 {
    success,
    timeout,
    disconnected,
    socket_error
};

[[nodiscard]]
inline constexpr std::array<std::uint8_t, 12>
make_admin_response_v1(AdminResponseCodeV1 code) noexcept
{
    return {
        0x41, 0x47, 0x52, 0x31, // AGR1
        0x01,
        static_cast<std::uint8_t>(code),
        0x00, 0x00,
        0x00, 0x00, 0x00, 0x00
    };
}

[[nodiscard]]
inline AdminWriteResultV1 write_admin_response_v1(
    int fd,
    AdminResponseCodeV1 code,
    std::chrono::milliseconds timeout =
        std::chrono::milliseconds{3000}
) noexcept
{
    if (fd < 0)
        return AdminWriteResultV1::socket_error;

    if (timeout.count() <= 0)
        return AdminWriteResultV1::timeout;

    const auto deadline =
        std::chrono::steady_clock::now() + timeout;

    const auto response = make_admin_response_v1(code);

    std::size_t sent = 0;

    while (sent < response.size()) {
        const auto now = std::chrono::steady_clock::now();

        if (now >= deadline)
            return AdminWriteResultV1::timeout;

        const auto remaining =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - now
            );

        const auto timeout_ms = static_cast<int>(
            remaining.count() > std::numeric_limits<int>::max()
                ? std::numeric_limits<int>::max()
                : remaining.count() > 0
                    ? remaining.count()
                    : 1
        );

        pollfd descriptor{};
        descriptor.fd = fd;
        descriptor.events = POLLOUT;

        const int poll_result =
            ::poll(&descriptor, 1, timeout_ms);

        if (poll_result == 0)
            continue;

        if (poll_result < 0) {
            if (errno == EINTR)
                continue;

            return AdminWriteResultV1::socket_error;
        }

        if ((descriptor.revents & (POLLNVAL | POLLERR)) != 0)
            return AdminWriteResultV1::socket_error;

        const auto count = ::send(
            fd,
            response.data() + sent,
            response.size() - sent,
            MSG_DONTWAIT | MSG_NOSIGNAL
        );

        if (count == 0)
            return AdminWriteResultV1::disconnected;

        if (count < 0) {
            if (errno == EINTR ||
                errno == EAGAIN ||
                errno == EWOULDBLOCK)
                continue;

            if (errno == EPIPE ||
                errno == ECONNRESET)
                return AdminWriteResultV1::disconnected;

            return AdminWriteResultV1::socket_error;
        }

        sent += static_cast<std::size_t>(count);
    }

    return AdminWriteResultV1::success;
}

} // namespace aegis::trust
