#pragma once

#include <aegis/control/native_boundary_handshake_state.hpp>
#include <aegis/control/native_boundary_session.hpp>

#include <chrono>
#include <memory>
#include <utility>

#include <sys/socket.h>
#include <unistd.h>

namespace aegis::control {

// Owns the connection during relay-side authentication.
// No application record interface is exposed before
// successful handshake completion and activation.
//
// Operations must be serialized by the owning caller.
// The handshake driver must use this connection for
// the complete authenticated exchange.

class NativeBoundaryActivation final {
public:
    using Clock = std::chrono::steady_clock;
    using Session = NativeBoundarySession;
    using Handshake = NativeBoundaryHandshakeState;

    explicit NativeBoundaryActivation(int owned_fd) noexcept
        : fd_(owned_fd)
    {
        int type = 0;
        socklen_t length = sizeof(type);

        sockaddr_storage peer{};
        socklen_t peer_length = sizeof(peer);

        if (fd_ < 0 ||
            ::getsockopt(
                fd_, SOL_SOCKET, SO_TYPE,
                &type, &length) != 0 ||
            type != SOCK_STREAM ||
            ::getpeername(
                fd_,
                reinterpret_cast<sockaddr*>(&peer),
                &peer_length) != 0) {
            close();
        }
    }

    NativeBoundaryActivation(
        const NativeBoundaryActivation&) = delete;

    NativeBoundaryActivation& operator=(
        const NativeBoundaryActivation&) = delete;

    NativeBoundaryActivation(
        NativeBoundaryActivation&&) = delete;

    NativeBoundaryActivation& operator=(
        NativeBoundaryActivation&&) = delete;

    ~NativeBoundaryActivation()
    {
        close();
    }

    [[nodiscard]]
    Handshake::Phase phase() const noexcept
    {
        return handshake_.phase();
    }

    [[nodiscard]]
    std::optional<NativeBoundaryChallenge> begin()
    {
        if (fd_ < 0)
            return std::nullopt;

        started_ = Clock::now();

        auto challenge = handshake_.begin(started_);

        if (!challenge)
            close();

        return challenge;
    }

    [[nodiscard]]
    bool authenticate_boundary(
        const SignedNativeTerminalAuthorization& authorization,
        const NativeTerminalTrustContext& trusted,
        std::uint64_t expected_circuit_id,
        ExtensionGrantDirection expected_direction,
        const crypto::HybridPublicKeys& trusted_boundary_keys,
        std::span<const std::uint8_t> handshake,
        const crypto::HybridSignature& signature,
        const crypto::X25519SharedSecret& classical,
        const crypto::MlKem768SharedSecret& pq,
        std::uint64_t wall_now)
    {
        if (fd_ < 0 ||
            !handshake_.authenticate_boundary(
                authorization,
                trusted,
                expected_circuit_id,
                expected_direction,
                trusted_boundary_keys,
                handshake,
                signature,
                classical,
                pq,
                wall_now,
                Clock::now())) {
            close();
            return false;
        }

        return true;
    }

    [[nodiscard]]
    bool confirm_relay(
        const NativeBoundaryConfirmation& boundary_proof,
        NativeBoundaryConfirmation& relay_proof)
    {
        if (fd_ < 0 ||
            !handshake_.confirm_relay(
                boundary_proof,
                Clock::now(),
                relay_proof)) {
            close();
            return false;
        }

        return true;
    }

    [[nodiscard]]
    bool finish(
        const NativeBoundaryConfirmation& acknowledgment)
    {
        if (fd_ < 0 ||
            !handshake_.finish(
                acknowledgment,
                Clock::now())) {
            close();
            return false;
        }

        return true;
    }

    // Borrowed descriptor for the handshake driver only.
    // Ownership remains here until successful activation.
    [[nodiscard]]
    int handshake_socket() const noexcept
    {
        return fd_;
    }

    [[nodiscard]]
    std::unique_ptr<Session> activate(
        Clock::time_point expires_at,
        Session::AuthorizationCheck authorization)
    {
        const auto now = Clock::now();

        if (fd_ < 0 ||
            handshake_.phase() !=
                Handshake::Phase::established ||
            now >= started_ + std::chrono::seconds{10} ||
            now >= expires_at ||
            !authorization) {
            close();
            return {};
        }

        try {
            if (!authorization()) {
                close();
                return {};
            }
        } catch (...) {
            close();
            return {};
        }

        NativeBoundaryTrafficKeys keys{};

        if (!handshake_.take_traffic_keys(keys)) {
            close();
            return {};
        }

        // Allocation occurs before the constructor receives
        // the descriptor. The session then owns the socket.
        try {
            auto session = std::unique_ptr<Session>(
                new Session(
                    std::exchange(fd_, -1),
                    std::move(keys.relay_to_boundary),
                    std::move(keys.boundary_to_relay),
                    NativeRecordDirection::relay_to_boundary,
                    expires_at,
                    std::move(authorization)));

            if (!session->active())
                return {};

            return session;
        } catch (...) {
            close();
            throw;
        }
    }

    void close() noexcept
    {
        handshake_.close();

        if (fd_ >= 0) {
            const int fd = std::exchange(fd_, -1);
            static_cast<void>(::shutdown(fd, SHUT_RDWR));
            static_cast<void>(::close(fd));
        }
    }

private:
    int fd_{-1};
    Handshake handshake_{};
    Clock::time_point started_{};
};

} // namespace aegis::control
