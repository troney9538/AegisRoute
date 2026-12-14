#pragma once

#include <aegis/control/native_boundary_transport.hpp>

#include <chrono>
#include <cstdint>
#include <functional>
#include <span>
#include <utility>
#include <vector>

namespace aegis::control {

enum class NativeBoundarySessionResult {
    success,
    closed,
    expired,
    revoked,
    authorization_failed,
    invalid_argument,
    transport_failure
};

// Post-authentication session lifecycle enforcement.
//
// The caller must independently authenticate the peer,
// validate terminal authorization and supply fresh keys.
//
// The authorization callback must be nonblocking,
// fail closed and remain valid for the session lifetime.
//
// All operations must be serialized by the owning caller.
// This class does not provide concurrent revocation or
// concurrent send/receive synchronization.

class NativeBoundarySession final {
public:
    using Clock = std::chrono::steady_clock;
    using Duration = std::chrono::milliseconds;
    using Result = NativeBoundarySessionResult;
    using Direction = NativeRecordDirection;
    using AuthorizationCheck = std::function<bool()>;

    NativeBoundarySession(
        int owned_fd,
        crypto::ChaCha20Poly1305Key&& send_key,
        crypto::ChaCha20Poly1305Key&& receive_key,
        Direction send_direction,
        Clock::time_point expires_at,
        AuthorizationCheck authorization)
        : transport_(
              owned_fd,
              std::move(send_key),
              std::move(receive_key),
              send_direction),
          expires_at_(expires_at),
          authorization_(std::move(authorization))
    {
        if (!transport_.active()) {
            terminate(Result::transport_failure);
            return;
        }

        static_cast<void>(check_authorization());
    }

    NativeBoundarySession(
        const NativeBoundarySession&) = delete;

    NativeBoundarySession& operator=(
        const NativeBoundarySession&) = delete;

    NativeBoundarySession(
        NativeBoundarySession&&) = delete;

    NativeBoundarySession& operator=(
        NativeBoundarySession&&) = delete;

    ~NativeBoundarySession()
    {
        close();
    }

    [[nodiscard]]
    bool active() noexcept
    {
        return check_authorization() == Result::success;
    }

    [[nodiscard]]
    Result terminal_reason() const noexcept
    {
        return terminal_reason_;
    }

    [[nodiscard]]
    NativeTransportResult last_transport_result()
        const noexcept
    {
        return last_transport_result_;
    }

    void close() noexcept
    {
        terminate(Result::closed);
    }

    void revoke() noexcept
    {
        terminate(Result::revoked);
    }

    [[nodiscard]]
    Result send_record(
        std::span<const std::uint8_t> plaintext,
        Duration timeout = Duration{3000})
    {
        const auto authorization = check_authorization();

        if (authorization != Result::success)
            return authorization;

        if (!valid_timeout(timeout) ||
            plaintext.empty() ||
            plaintext.size() >
                NativeBoundaryRecordChannel::max_plaintext) {
            return terminate(Result::invalid_argument);
        }

        const auto bounded = bounded_timeout(timeout);

        if (bounded <= Duration::zero())
            return terminate(Result::expired);

        last_transport_result_ =
            transport_.send_record(plaintext, bounded);

        return finish_operation();
    }

    [[nodiscard]]
    Result receive_record(
        std::vector<std::uint8_t>& plaintext,
        Duration timeout = Duration{3000})
    {
        native_transport_detail::cleanse_output(plaintext);

        const auto authorization = check_authorization();

        if (authorization != Result::success)
            return authorization;

        if (!valid_timeout(timeout))
            return terminate(Result::invalid_argument);

        const auto bounded = bounded_timeout(timeout);

        if (bounded <= Duration::zero())
            return terminate(Result::expired);

        last_transport_result_ =
            transport_.receive_record(plaintext, bounded);

        const auto result = finish_operation();

        if (result != Result::success)
            native_transport_detail::cleanse_output(
                plaintext);

        return result;
    }

private:
    [[nodiscard]]
    static bool valid_timeout(Duration timeout) noexcept
    {
        return timeout > Duration::zero() &&
               timeout <= std::chrono::minutes{5};
    }

    [[nodiscard]]
    Duration bounded_timeout(
        Duration requested) const noexcept
    {
        const auto now = Clock::now();

        if (now >= expires_at_)
            return Duration::zero();

        const auto remaining = expires_at_ - now;

        // Avoid extending an operation past the session
        // deadline by rounding a partial millisecond up.
        if (remaining >= requested)
            return requested;

        return std::chrono::duration_cast<Duration>(
            remaining);
    }

    Result terminate(Result reason) noexcept
    {
        // Preserve the first terminal reason.
        if (terminal_reason_ == Result::success)
            terminal_reason_ = reason;

        transport_.close();

        return terminal_reason_;
    }

    [[nodiscard]]
    Result check_authorization() noexcept
    {
        if (terminal_reason_ != Result::success)
            return terminal_reason_;

        if (Clock::now() >= expires_at_)
            return terminate(Result::expired);

        if (!transport_.active())
            return terminate(Result::transport_failure);

        return evaluate_policy();
    }

    [[nodiscard]]
    Result evaluate_policy() noexcept
    {
        if (!authorization_)
            return terminate(
                Result::authorization_failed);

        try {
            if (!authorization_())
                return terminate(Result::revoked);
        } catch (...) {
            return terminate(
                Result::authorization_failed);
        }

        if (Clock::now() >= expires_at_)
            return terminate(Result::expired);

        return Result::success;
    }

    [[nodiscard]]
    Result finish_operation() noexcept
    {
        if (Clock::now() >= expires_at_)
            return terminate(Result::expired);

        if (last_transport_result_ !=
            NativeTransportResult::success) {
            return terminate(
                Result::transport_failure);
        }

        return check_authorization();
    }

    NativeBoundaryTransport transport_;

    const Clock::time_point expires_at_;

    AuthorizationCheck authorization_;

    Result terminal_reason_{Result::success};

    NativeTransportResult last_transport_result_{
        NativeTransportResult::success
    };
};

} // namespace aegis::control
