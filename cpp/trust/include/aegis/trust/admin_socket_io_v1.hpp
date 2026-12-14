#pragma once

#include <aegis/trust/admin_protocol_v1.hpp>

#include <array>
#include <chrono>
#include <cerrno>
#include <cstdint>
#include <limits>
#include <optional>
#include <poll.h>
#include <span>
#include <sys/socket.h>
#include <vector>

namespace aegis::trust {

enum class AdminReadResultV1 {
    success,
    timeout,
    disconnected,
    socket_error,
    invalid_frame
};

struct AdminRequestFrameV1 {
    AdminFrameHeaderV1 header{};
    std::vector<std::uint8_t> payload;
};

namespace detail {

inline AdminReadResultV1 read_exact_v1(
    int fd,
    std::span<std::uint8_t> destination,
    std::chrono::steady_clock::time_point deadline
) noexcept
{
    if (fd < 0)
        return AdminReadResultV1::socket_error;

    std::size_t received = 0;

    while (received < destination.size()) {
        const auto now = std::chrono::steady_clock::now();

        if (now >= deadline)
            return AdminReadResultV1::timeout;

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
        descriptor.events = POLLIN;

        const int poll_result = ::poll(
            &descriptor, 1, timeout_ms
        );

        if (poll_result == 0)
            continue;

        if (poll_result < 0) {
            if (errno == EINTR)
                continue;

            return AdminReadResultV1::socket_error;
        }

        if ((descriptor.revents & POLLNVAL) != 0)
            return AdminReadResultV1::socket_error;

        if ((descriptor.revents & POLLERR) != 0)
            return AdminReadResultV1::socket_error;

        const auto count = ::recv(
            fd,
            destination.data() + received,
            destination.size() - received,
            MSG_DONTWAIT
        );

        if (count == 0)
            return AdminReadResultV1::disconnected;

        if (count < 0) {
            if (errno == EINTR ||
                errno == EAGAIN ||
                errno == EWOULDBLOCK)
                continue;

            return AdminReadResultV1::socket_error;
        }

        received += static_cast<std::size_t>(count);
    }

    return AdminReadResultV1::success;
}

} // namespace detail

inline AdminReadResultV1 read_admin_request_v1(
    int fd,
    AdminRequestFrameV1& output,
    std::chrono::milliseconds timeout =
        std::chrono::milliseconds{3000}
)
{
    output = {};

    if (timeout.count() <= 0)
        return AdminReadResultV1::timeout;

    const auto deadline =
        std::chrono::steady_clock::now() + timeout;

    std::array<std::uint8_t, admin_frame_header_size_v1> raw{};

    auto result = detail::read_exact_v1(
        fd, raw, deadline
    );

    if (result != AdminReadResultV1::success)
        return result;

    AdminFrameHeaderV1 header{};

    if (parse_admin_frame_header_v1(raw, header) !=
        AdminFrameResultV1::valid)
        return AdminReadResultV1::invalid_frame;

    std::vector<std::uint8_t> payload(
        header.payload_length
    );

    if (!payload.empty()) {
        result = detail::read_exact_v1(
            fd, payload, deadline
        );

        if (result != AdminReadResultV1::success)
            return result;
    }

    output.header = header;
    output.payload = std::move(payload);

    return AdminReadResultV1::success;
}

} // namespace aegis::trust
