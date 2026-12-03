#pragma once

#include <aegis/control/relay_inventory_receive_v1.hpp>

#include <cerrno>
#include <chrono>
#include <poll.h>
#include <sys/socket.h>

namespace aegis::control {

[[nodiscard]] inline bool read_relay_inventory_frame_v1(
    int fd,
    std::vector<std::uint8_t>& frame,
    std::chrono::steady_clock::time_point deadline,
    std::uint32_t maximum_payload = max_relay_inventory_bytes_v1)
{
    using Clock = std::chrono::steady_clock;

    const auto read_exact = [&](std::span<std::uint8_t> output, bool eof = false) {
        while (!output.empty()) {
            const auto now = Clock::now();
            if (now >= deadline)
                return false;

            const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(
                deadline - now);
            const auto wait = std::min(remaining, std::chrono::milliseconds(1000));
            pollfd event{fd, POLLIN, 0};
            const int ready = ::poll(&event, 1, static_cast<int>(wait.count()));
            if (ready < 0 && errno == EINTR)
                continue;
            if (ready == 0)
                continue;
            if (ready < 0 || (event.revents & (POLLERR | POLLNVAL)))
                return false;

            const auto bytes = ::recv(fd, output.data(), output.size(), MSG_DONTWAIT);
            if (bytes < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK))
                continue;
            if (eof)
                return bytes == 0;
            if (bytes <= 0)
                return false;
            output = output.subspan(static_cast<std::size_t>(bytes));
        }
        return true;
    };

    RelayInventoryLengthV1 prefix{};
    std::uint32_t size{};
    if (!read_exact(prefix) || !decode_relay_inventory_length_v1(prefix, size) ||
        size > maximum_payload)
        return false;

    constexpr auto signature_size =
        crypto::ed25519_signature_size + crypto::ml_dsa_65_signature_size;
    std::vector<std::uint8_t> candidate(prefix.size() + signature_size + size);
    std::copy(prefix.begin(), prefix.end(), candidate.begin());
    std::array<std::uint8_t, 1> trailing{};
    if (!read_exact(std::span{candidate}.subspan(prefix.size())) ||
        !read_exact(trailing, true))
        return false;

    frame = std::move(candidate);
    return true;
}

} // namespace aegis::control
