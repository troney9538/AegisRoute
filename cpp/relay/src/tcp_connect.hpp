#pragma once

#include <cerrno>
#include <chrono>
#include <climits>
#include <cstdint>

#include <arpa/inet.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>

namespace aegis::relay {

[[nodiscard]]
inline bool connect_with_timeout(
    const int socket_fd,
    const sockaddr* destination,
    const socklen_t destination_length,
    const int timeout_ms)
{
    if (socket_fd < 0 ||
        destination == nullptr ||
        timeout_ms <= 0) {
        return false;
    }

    if ((destination->sa_family == AF_INET &&
         destination_length != sizeof(sockaddr_in)) ||
        (destination->sa_family == AF_INET6 &&
         destination_length != sizeof(sockaddr_in6)) ||
        (destination->sa_family != AF_INET &&
         destination->sa_family != AF_INET6)) {
        return false;
    }

    const int original_flags =
        ::fcntl(socket_fd, F_GETFL, 0);

    if (original_flags < 0) {
        return false;
    }

    if (::fcntl(
            socket_fd,
            F_SETFL,
            original_flags | O_NONBLOCK) < 0) {
        return false;
    }

    bool connected = false;

    const int result =
        ::connect(
            socket_fd,
            destination,
            destination_length);

    if (result == 0) {
        connected = true;
    }
    else if (errno == EINPROGRESS) {
        using Clock = std::chrono::steady_clock;

        const auto deadline =
            Clock::now() +
            std::chrono::milliseconds(timeout_ms);

        while (true) {
            const auto remaining =
                deadline - Clock::now();

            if (remaining <= Clock::duration::zero()) {
                break;
            }

            const auto remaining_ms =
                std::chrono::ceil<
                    std::chrono::milliseconds>(
                    remaining).count();

            const int poll_timeout =
                remaining_ms > INT_MAX
                    ? INT_MAX
                    : static_cast<int>(remaining_ms);

            pollfd descriptor{};
            descriptor.fd = socket_fd;
            descriptor.events = POLLOUT;

            const int poll_result =
                ::poll(
                    &descriptor,
                    1,
                    poll_timeout);

            if (poll_result < 0) {
                if (errno == EINTR) {
                    continue;
                }

                break;
            }

            if (poll_result == 0) {
                break;
            }

            int socket_error = 0;
            socklen_t error_length =
                sizeof(socket_error);

            if (::getsockopt(
                    socket_fd,
                    SOL_SOCKET,
                    SO_ERROR,
                    &socket_error,
                    &error_length) == 0 &&
                error_length == sizeof(socket_error) &&
                socket_error == 0 &&
                (descriptor.revents & POLLOUT) != 0) {

                connected = true;
            }

            break;
        }
    }

    if (::fcntl(
            socket_fd,
            F_SETFL,
            original_flags) < 0) {
        return false;
    }

    return connected;
}

[[nodiscard]]
inline bool connect_with_timeout(
    const int socket_fd,
    const sockaddr_in& destination,
    const int timeout_ms)
{
    return connect_with_timeout(
        socket_fd,
        reinterpret_cast<const sockaddr*>(&destination),
        sizeof(destination),
        timeout_ms);
}

[[nodiscard]]
inline bool connect_with_timeout(
    const int socket_fd,
    const sockaddr_in6& destination,
    const int timeout_ms)
{
    return connect_with_timeout(
        socket_fd,
        reinterpret_cast<const sockaddr*>(&destination),
        sizeof(destination),
        timeout_ms);
}

} // namespace aegis::relay
