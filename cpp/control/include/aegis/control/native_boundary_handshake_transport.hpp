#pragma once

#include <aegis/control/native_boundary_transport.hpp>

#include <array>
#include <chrono>
#include <cstdint>
#include <span>
#include <vector>

namespace aegis::control {

enum class NativeBoundaryHandshakeMessage : std::uint8_t {
    relay_hello = 1,
    boundary_hello = 2,
    relay_identity_proof = 3,
    boundary_confirmation = 4,
    relay_confirmation = 5,
    acknowledgment = 6
};

inline constexpr std::size_t
    native_boundary_handshake_header_size = 9;

inline constexpr std::size_t
    native_boundary_handshake_max_payload = 32768;

using NativeBoundaryHandshakeHeader =
    std::array<
        std::uint8_t,
        native_boundary_handshake_header_size>;

[[nodiscard]]
inline bool valid_boundary_handshake_message(
    NativeBoundaryHandshakeMessage type) noexcept
{
    const auto value =
        static_cast<std::uint8_t>(type);

    return value >= 1 && value <= 6;
}

[[nodiscard]]
inline bool encode_boundary_handshake_header(
    NativeBoundaryHandshakeMessage type,
    std::size_t length,
    NativeBoundaryHandshakeHeader& output) noexcept
{
    if (!valid_boundary_handshake_message(type) ||
        length == 0 ||
        length > native_boundary_handshake_max_payload)
        return false;

    NativeBoundaryHandshakeHeader candidate{
        'A', 'G', 'H', 1
    };

    candidate[4] =
        static_cast<std::uint8_t>(type);

    for (unsigned i = 0; i < 4; ++i) {
        candidate[8 - i] =
            static_cast<std::uint8_t>(
                length >> (8 * i));
    }

    output = candidate;
    return true;
}

[[nodiscard]]
inline bool decode_boundary_handshake_header(
    std::span<const std::uint8_t> input,
    NativeBoundaryHandshakeMessage& type,
    std::uint32_t& length) noexcept
{
    if (input.size() !=
            native_boundary_handshake_header_size ||
        input[0] != 'A' ||
        input[1] != 'G' ||
        input[2] != 'H' ||
        input[3] != 1)
        return false;

    const auto candidate_type =
        static_cast<NativeBoundaryHandshakeMessage>(
            input[4]);

    std::uint32_t candidate_length = 0;

    for (unsigned i = 5; i < 9; ++i) {
        candidate_length =
            (candidate_length << 8) | input[i];
    }

    if (!valid_boundary_handshake_message(
            candidate_type) ||
        candidate_length == 0 ||
        candidate_length >
            native_boundary_handshake_max_payload)
        return false;

    type = candidate_type;
    length = candidate_length;

    return true;
}

// Borrows a socket owned by the authentication driver.
// Does not establish identity or authorize application data.
//
// Every handshake message shares one absolute deadline.
// Any failure permanently disables this framing object.
// The owning authentication driver must close its socket.

class NativeBoundaryHandshakeTransport final {
public:
    using Clock = std::chrono::steady_clock;
    using Result = NativeTransportResult;
    using Message = NativeBoundaryHandshakeMessage;

    NativeBoundaryHandshakeTransport(
        int borrowed_fd,
        Clock::time_point deadline) noexcept
        : fd_(borrowed_fd),
          deadline_(deadline),
          active_(
              borrowed_fd >= 0 &&
              Clock::now() < deadline &&
              deadline - Clock::now() <=
                  std::chrono::seconds{10})
    {}

    NativeBoundaryHandshakeTransport(
        const NativeBoundaryHandshakeTransport&) = delete;

    NativeBoundaryHandshakeTransport& operator=(
        const NativeBoundaryHandshakeTransport&) = delete;

    [[nodiscard]]
    bool active() const noexcept
    {
        return active_ && Clock::now() < deadline_;
    }

    [[nodiscard]]
    Result send(
        Message type,
        std::span<const std::uint8_t> payload)
    {
        if (!active_)
            return Result::closed;

        if (Clock::now() >= deadline_)
            return fail(Result::timeout);

        NativeBoundaryHandshakeHeader header{};

        if (!encode_boundary_handshake_header(
                type, payload.size(), header))
            return fail(Result::invalid_argument);

        auto result =
            native_transport_detail::write_exact(
                fd_, header, deadline_);

        if (result != Result::success)
            return fail(result);

        result =
            native_transport_detail::write_exact(
                fd_, payload, deadline_);

        if (result != Result::success)
            return fail(result);

        return Result::success;
    }

    [[nodiscard]]
    Result receive(
        Message expected,
        std::vector<std::uint8_t>& output)
    {
        native_transport_detail::cleanse_output(output);

        if (!active_)
            return Result::closed;

        if (Clock::now() >= deadline_)
            return fail(Result::timeout);

        if (!valid_boundary_handshake_message(expected))
            return fail(Result::invalid_argument);

        try {
            NativeBoundaryHandshakeHeader header{};

            auto result =
                native_transport_detail::read_exact(
                    fd_, header, deadline_);

            if (result != Result::success)
                return fail(result);

            Message received{};
            std::uint32_t length{};

            if (!decode_boundary_handshake_header(
                    header, received, length) ||
                received != expected)
                return fail(Result::invalid_frame);

            output.resize(length);

            result =
                native_transport_detail::read_exact(
                    fd_, output, deadline_);

            if (result != Result::success) {
                native_transport_detail::cleanse_output(
                    output);

                return fail(result);
            }

            return Result::success;

        } catch (...) {
            native_transport_detail::cleanse_output(
                output);

            return fail(Result::internal_error);
        }
    }

private:
    Result fail(Result result) noexcept
    {
        active_ = false;
        return result;
    }

    int fd_{-1};
    Clock::time_point deadline_{};
    bool active_{false};
};

} // namespace aegis::control
