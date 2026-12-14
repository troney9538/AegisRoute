#pragma once

#include <aegis/control/native_boundary_records.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <limits>
#include <span>
#include <utility>
#include <vector>

#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace aegis::control {

using NativeRecordDirection =
    NativeBoundaryRecordDirection;

inline constexpr std::size_t
    native_record_header_size = 17;

inline constexpr std::size_t
    native_record_tag_size =
        crypto::chacha20_poly1305_tag_size;

using NativeRecordHeaderBytes =
    std::array<std::uint8_t,
               native_record_header_size>;

struct NativeRecordWireHeader {
    NativeRecordDirection direction{};
    std::uint64_t sequence{};
    std::uint32_t length{};
};

[[nodiscard]]
inline bool valid_native_record_header(
    const NativeRecordWireHeader& header) noexcept
{
    return
        (header.direction ==
            NativeRecordDirection::relay_to_boundary ||
         header.direction ==
            NativeRecordDirection::boundary_to_relay) &&
        header.sequence <
            NativeBoundaryRecordChannel::record_limit &&
        header.length > 0 &&
        header.length <=
            NativeBoundaryRecordChannel::max_plaintext;
}

[[nodiscard]]
inline bool encode_native_record_header(
    const NativeRecordWireHeader& header,
    NativeRecordHeaderBytes& output) noexcept
{
    if (!valid_native_record_header(header))
        return false;

    NativeRecordHeaderBytes candidate{
        'A', 'G', 'R', 1
    };

    candidate[4] =
        static_cast<std::uint8_t>(header.direction);

    for (unsigned i = 0; i < 8; ++i)
        candidate[12 - i] =
            static_cast<std::uint8_t>(
                header.sequence >> (8 * i));

    for (unsigned i = 0; i < 4; ++i)
        candidate[16 - i] =
            static_cast<std::uint8_t>(
                header.length >> (8 * i));

    output = candidate;
    return true;
}

[[nodiscard]]
inline bool decode_native_record_header(
    std::span<const std::uint8_t> input,
    NativeRecordWireHeader& output) noexcept
{
    if (input.size() != native_record_header_size ||
        input[0] != 'A' ||
        input[1] != 'G' ||
        input[2] != 'R' ||
        input[3] != 1)
        return false;

    NativeRecordWireHeader candidate{};

    candidate.direction =
        static_cast<NativeRecordDirection>(input[4]);

    for (unsigned i = 5; i < 13; ++i)
        candidate.sequence =
            (candidate.sequence << 8) | input[i];

    for (unsigned i = 13; i < 17; ++i)
        candidate.length =
            (candidate.length << 8) | input[i];

    if (!valid_native_record_header(candidate))
        return false;

    output = candidate;
    return true;
}

enum class NativeTransportResult {
    success,
    closed,
    timeout,
    disconnected,
    socket_error,
    invalid_frame,
    authentication_failed,
    invalid_argument,
    internal_error
};

namespace native_transport_detail {

using Clock = std::chrono::steady_clock;

inline NativeTransportResult transfer_exact(
    int fd,
    std::uint8_t* destination,
    const std::uint8_t* source,
    std::size_t size,
    Clock::time_point deadline,
    bool writing) noexcept
{
    if (fd < 0)
        return NativeTransportResult::closed;

    std::size_t transferred = 0;

    while (transferred < size) {
        const auto now = Clock::now();

        if (now >= deadline)
            return NativeTransportResult::timeout;

        const auto remaining =
            std::chrono::ceil<
                std::chrono::milliseconds>(
                    deadline - now).count();

        const int timeout_ms =
            static_cast<int>(
                std::clamp<std::int64_t>(
                    static_cast<std::int64_t>(remaining),
                    1,
                    std::numeric_limits<int>::max()));

        pollfd descriptor{};
        descriptor.fd = fd;
        descriptor.events =
            writing ? POLLOUT : POLLIN;

        const int ready =
            ::poll(&descriptor, 1, timeout_ms);

        if (ready == 0)
            continue;

        if (ready < 0) {
            if (errno == EINTR)
                continue;

            return NativeTransportResult::socket_error;
        }

        if (descriptor.revents & POLLNVAL)
            return NativeTransportResult::socket_error;

        if (Clock::now() >= deadline)
            return NativeTransportResult::timeout;

        ssize_t count = 0;

        if (writing) {
            count = ::send(
                fd,
                source + transferred,
                size - transferred,
                MSG_DONTWAIT | MSG_NOSIGNAL);
        } else {
            count = ::recv(
                fd,
                destination + transferred,
                size - transferred,
                MSG_DONTWAIT);
        }

        if (count == 0)
            return NativeTransportResult::disconnected;

        if (count < 0) {
            if (errno == EINTR ||
                errno == EAGAIN ||
                errno == EWOULDBLOCK)
                continue;

            if (errno == EPIPE ||
                errno == ECONNRESET ||
                errno == ENOTCONN)
                return NativeTransportResult::disconnected;

            return NativeTransportResult::socket_error;
        }

        transferred +=
            static_cast<std::size_t>(count);
    }

    if (Clock::now() >= deadline)
        return NativeTransportResult::timeout;

    return NativeTransportResult::success;
}

inline NativeTransportResult read_exact(
    int fd,
    std::span<std::uint8_t> output,
    Clock::time_point deadline) noexcept
{
    return transfer_exact(
        fd, output.data(), nullptr,
        output.size(), deadline, false);
}

inline NativeTransportResult write_exact(
    int fd,
    std::span<const std::uint8_t> input,
    Clock::time_point deadline) noexcept
{
    return transfer_exact(
        fd, nullptr, input.data(),
        input.size(), deadline, true);
}

inline void cleanse_output(
    std::vector<std::uint8_t>& output) noexcept
{
    if (!output.empty())
        OPENSSL_cleanse(
            output.data(), output.size());

    output.clear();
}

} // namespace native_transport_detail

// Owns one connected stream socket and two directional keys.
//
// This is a post-authentication transport primitive.
// Construction alone does not authenticate a peer.
//
// Operations must be serialized by the owning caller.
// Concurrent send/receive/close is not supported yet.
class NativeBoundaryTransport final {
public:
    using Direction = NativeRecordDirection;
    using Result = NativeTransportResult;
    using Clock = std::chrono::steady_clock;

    NativeBoundaryTransport(
        int owned_fd,
        crypto::ChaCha20Poly1305Key&& send_key,
        crypto::ChaCha20Poly1305Key&& receive_key,
        Direction send_direction)
        : fd_(owned_fd),
          send_direction_(send_direction),
          receive_direction_(
              send_direction ==
                  Direction::relay_to_boundary
                  ? Direction::boundary_to_relay
                  : Direction::relay_to_boundary),
          sender_(
              std::move(send_key),
              send_direction_),
          receiver_(
              std::move(receive_key),
              receive_direction_)
    {
        if (fd_ < 0 ||
            !sender_.active() ||
            !receiver_.active()) {
            close();
            return;
        }

        int type = 0;
        socklen_t type_size = sizeof(type);

        sockaddr_storage peer{};
        socklen_t peer_size = sizeof(peer);

        if (::getsockopt(
                fd_, SOL_SOCKET, SO_TYPE,
                &type, &type_size) != 0 ||
            type != SOCK_STREAM ||
            ::getpeername(
                fd_,
                reinterpret_cast<sockaddr*>(&peer),
                &peer_size) != 0)
            close();
    }

    NativeBoundaryTransport(
        const NativeBoundaryTransport&) = delete;

    NativeBoundaryTransport& operator=(
        const NativeBoundaryTransport&) = delete;

    NativeBoundaryTransport(
        NativeBoundaryTransport&&) = delete;

    NativeBoundaryTransport& operator=(
        NativeBoundaryTransport&&) = delete;

    ~NativeBoundaryTransport()
    {
        close();
    }

    [[nodiscard]]
    bool active() const noexcept
    {
        return fd_ >= 0 &&
            sender_.active() &&
            receiver_.active();
    }

    void close() noexcept
    {
        sender_.close();
        receiver_.close();

        if (fd_ >= 0) {
            const int owned =
                std::exchange(fd_, -1);

            ::shutdown(owned, SHUT_RDWR);
            ::close(owned);
        }
    }

    [[nodiscard]]
    Result send_record(
        std::span<const std::uint8_t> plaintext,
        std::chrono::milliseconds timeout =
            std::chrono::milliseconds{3000})
    {
        if (!active())
            return fail(Result::closed);

        if (timeout.count() <= 0 ||
            timeout > std::chrono::minutes{5} ||
            plaintext.empty() ||
            plaintext.size() >
                NativeBoundaryRecordChannel::max_plaintext)
            return fail(Result::invalid_argument);

        const auto deadline = Clock::now() + timeout;

        try {
            NativeBoundaryRecord record{};

            if (!sender_.seal(plaintext, record))
                return fail(Result::authentication_failed);

            NativeRecordHeaderBytes header{};

            if (!encode_native_record_header(
                    NativeRecordWireHeader{
                        send_direction_,
                        record.sequence,
                        static_cast<std::uint32_t>(
                            record.encrypted.ciphertext.size())
                    },
                    header))
                return fail(Result::invalid_frame);

            auto result =
                native_transport_detail::write_exact(
                    fd_, header, deadline);

            if (result != Result::success)
                return fail(result);

            result =
                native_transport_detail::write_exact(
                    fd_,
                    record.encrypted.ciphertext,
                    deadline);

            if (result != Result::success)
                return fail(result);

            result =
                native_transport_detail::write_exact(
                    fd_,
                    record.encrypted.tag,
                    deadline);

            if (result != Result::success)
                return fail(result);

            return Result::success;

        } catch (...) {
            return fail(Result::internal_error);
        }
    }

    [[nodiscard]]
    Result receive_record(
        std::vector<std::uint8_t>& plaintext,
        std::chrono::milliseconds timeout =
            std::chrono::milliseconds{3000})
    {
        native_transport_detail::cleanse_output(
            plaintext);

        if (!active())
            return fail(Result::closed);

        if (timeout.count() <= 0 ||
            timeout > std::chrono::minutes{5})
            return fail(Result::invalid_argument);

        const auto deadline = Clock::now() + timeout;

        try {
            NativeRecordHeaderBytes raw{};

            auto result =
                native_transport_detail::read_exact(
                    fd_, raw, deadline);

            if (result != Result::success)
                return fail(result);

            NativeRecordWireHeader header{};

            if (!decode_native_record_header(
                    raw, header) ||
                header.direction != receive_direction_ ||
                header.sequence != receiver_.next_sequence())
                return fail(Result::invalid_frame);

            // Allocate only after validating all header fields.
            NativeBoundaryRecord record{};
            record.sequence = header.sequence;

            record.encrypted.ciphertext.resize(
                header.length);

            result =
                native_transport_detail::read_exact(
                    fd_,
                    record.encrypted.ciphertext,
                    deadline);

            if (result != Result::success)
                return fail(result);

            result =
                native_transport_detail::read_exact(
                    fd_,
                    record.encrypted.tag,
                    deadline);

            if (result != Result::success)
                return fail(result);

            if (!receiver_.open(record, plaintext))
                return fail(Result::authentication_failed);

            if (Clock::now() >= deadline) {
                native_transport_detail::cleanse_output(
                    plaintext);

                return fail(Result::timeout);
            }

            return Result::success;

        } catch (...) {
            native_transport_detail::cleanse_output(
                plaintext);

            return fail(Result::internal_error);
        }
    }

private:
    Result fail(Result result) noexcept
    {
        close();
        return result;
    }

    int fd_{-1};

    Direction send_direction_{};
    Direction receive_direction_{};

    NativeBoundaryRecordChannel sender_;
    NativeBoundaryRecordChannel receiver_;
};

} // namespace aegis::control
