#pragma once

#include "native_transport_routes.hpp"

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
    const int timeout_ms,
    int* connection_error = nullptr)
{
    const auto fail = [&](int error) {
        if (connection_error != nullptr) *connection_error = error;
        errno = error;
        return false;
    };
    if (connection_error != nullptr) *connection_error = 0;
    if (socket_fd < 0) return fail(EBADF);
    if (destination == nullptr || timeout_ms <= 0) return fail(EINVAL);

    if ((destination->sa_family == AF_INET &&
         destination_length != sizeof(sockaddr_in)) ||
        (destination->sa_family == AF_INET6 &&
         destination_length != sizeof(sockaddr_in6)) ||
        (destination->sa_family != AF_INET &&
         destination->sa_family != AF_INET6)) {
        return fail(EINVAL);
    }

    TcpEndpoint selected;
    if(!native_transport_destination(destination,destination_length,selected))return fail(EACCES);
    destination = reinterpret_cast<const sockaddr*>(&selected.address);

    const int original_flags =
        ::fcntl(socket_fd, F_GETFL, 0);

    if (original_flags < 0) {
        return fail(errno);
    }

    if (::fcntl(
            socket_fd,
            F_SETFL,
            original_flags | O_NONBLOCK) < 0) {
        return fail(errno);
    }

    bool connected = false;
    int failure = ETIMEDOUT;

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
                failure = ETIMEDOUT;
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
                failure = errno;
                if (errno == EINTR) {
                    continue;
                }

                break;
            }

            if (poll_result == 0) {
                failure = ETIMEDOUT;
                break;
            }

            int socket_error = 0;
            socklen_t error_length =
                sizeof(socket_error);

            if (::getsockopt(socket_fd, SOL_SOCKET, SO_ERROR,
                    &socket_error, &error_length) != 0) {
                failure = errno;
            } else if (error_length != sizeof(socket_error)) {
                failure = EIO;
            } else if (socket_error != 0) {
                failure = socket_error;
            } else if ((descriptor.revents & POLLOUT) != 0) {
                connected = true;
            } else {
                failure = ECONNABORTED;
            }

            break;
        }
    }

    else if (result < 0) {
        failure = errno;
    }

    if (::fcntl(
            socket_fd,
            F_SETFL,
            original_flags) < 0) {
        return fail(errno);
    }

    return connected ? true : fail(failure);
}

[[nodiscard]]
inline bool connect_with_timeout(
    const int socket_fd,
    const sockaddr_in& destination,
    const int timeout_ms,
    int* connection_error = nullptr)
{
    return connect_with_timeout(
        socket_fd,
        reinterpret_cast<const sockaddr*>(&destination),
        sizeof(destination),
        timeout_ms, connection_error);
}

[[nodiscard]]
inline bool connect_with_timeout(
    const int socket_fd,
    const sockaddr_in6& destination,
    const int timeout_ms,
    int* connection_error = nullptr)
{
    return connect_with_timeout(
        socket_fd,
        reinterpret_cast<const sockaddr*>(&destination),
        sizeof(destination),
        timeout_ms, connection_error);
}

} // namespace aegis::relay
