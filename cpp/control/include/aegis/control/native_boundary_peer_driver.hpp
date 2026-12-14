#pragma once

#include <aegis/control/native_boundary_authorization_lifetime.hpp>

#include <aegis/control/native_boundary_hybrid_exchange.hpp>
#include <aegis/control/native_boundary_confirmation.hpp>

#include <memory>
#include <utility>

namespace aegis::control {

struct NativeBoundaryPeerParameters {
    NativeBoundaryRelayHandshakeParameters handshake;
    crypto::HybridPublicKeys relay_keys;
};

class NativeBoundaryPeerDriver final {
public:
    using Clock = std::chrono::steady_clock;
    using Session = NativeBoundarySession;
    using Message = NativeBoundaryHandshakeMessage;
    using Result = NativeBoundaryRelayDriverResult;
    using Role = NativeBoundaryConfirmationRole;
    using Bytes = boundary_exchange::Bytes;
    using WallClock = std::function<std::uint64_t()>;

    explicit NativeBoundaryPeerDriver(int owned_fd) noexcept
        : fd_(owned_fd)
    {}

    NativeBoundaryPeerDriver(
        const NativeBoundaryPeerDriver&) = delete;

    NativeBoundaryPeerDriver& operator=(
        const NativeBoundaryPeerDriver&) = delete;

    ~NativeBoundaryPeerDriver()
    {
        close();
    }

    [[nodiscard]]
    Result result() const noexcept
    {
        return result_;
    }

    [[nodiscard]]
    std::unique_ptr<Session> establish(
        const NativeBoundaryPeerParameters& parameters,
        const crypto::Ed25519PrivateKey& boundary_ed25519,
        const crypto::MlDsa65PrivateKey& boundary_ml_dsa,
        const WallClock& wall_clock,
        Clock::time_point session_expiry,
        Session::AuthorizationCheck authorization)
    {
        if (used_)
            return fail(Result::invalid_configuration);

        used_ = true;

        try {
            if (!wall_clock ||
                !authorization ||
                parameters.handshake.circuit_id == 0 ||
                Clock::now() >= session_expiry)
                return fail(Result::invalid_configuration);

            if (!authorization())
                return fail(Result::authorization_failed);

            const auto deadline =
                Clock::now() + std::chrono::seconds{10};

            NativeBoundaryHandshakeTransport wire(
                fd_, deadline);

            if (!wire.active())
                return fail(Result::initialization_failed);

            const auto& p = parameters.handshake;

            const auto authorized_now = [&]() {
                const auto now = wall_clock();

                return Clock::now() < deadline &&
                       Clock::now() < session_expiry &&
                       now != 0 &&
                       now < p.authorization.binding
                           .expires_at_unix_seconds &&
                       authorization();
            };

            if (!authorized_now())
                return fail(Result::authorization_failed);

            Bytes relay_hello{};
            Bytes response{};
            Bytes relay_identity{};
            Bytes incoming{};

            if (wire.receive(
                    Message::relay_hello,
                    relay_hello) !=
                NativeTransportResult::success)
                return fail(Result::wire_failure);

            NativeBoundaryPeerAuthentication peer{};

            if (!authorized_now())
                return fail(Result::authorization_failed);

            if (!peer.begin(
                    p.authorization,
                    p.trusted,
                    p.circuit_id,
                    p.direction,
                    relay_hello,
                    boundary_ed25519,
                    boundary_ml_dsa,
                    wall_clock(),
                    response))
                return fail(Result::authentication_failed);

            if (wire.send(
                    Message::boundary_hello,
                    response) !=
                NativeTransportResult::success)
                return fail(Result::wire_failure);

            if (wire.receive(
                    Message::relay_identity_proof,
                    relay_identity) !=
                NativeTransportResult::success)
                return fail(Result::wire_failure);

            if (!authorized_now())
                return fail(Result::authorization_failed);

            NativeBoundaryTrafficKeys keys{};
            crypto::HybridTranscriptHash transcript{};

            if (!peer.authenticate_relay(
                    p.trusted,
                    parameters.relay_keys,
                    p.boundary_keys,
                    relay_identity,
                    wall_clock(),
                    keys,
                    &transcript))
                return fail(Result::authentication_failed);

            NativeBoundaryConfirmation boundary_proof{};
            NativeBoundaryConfirmation relay_proof{};
            NativeBoundaryConfirmation acknowledgment{};

            if (!make_native_boundary_confirmation(
                    keys.confirmation,
                    transcript,
                    Role::boundary,
                    boundary_proof))
                return fail(Result::confirmation_failed);

            if (wire.send(
                    Message::boundary_confirmation,
                    boundary_proof) !=
                NativeTransportResult::success)
                return fail(Result::wire_failure);

            if (wire.receive(
                    Message::relay_confirmation,
                    incoming) !=
                NativeTransportResult::success)
                return fail(Result::wire_failure);

            if (incoming.size() != relay_proof.size())
                return fail(Result::confirmation_failed);

            std::copy(
                incoming.begin(),
                incoming.end(),
                relay_proof.begin());

            if (!verify_native_boundary_confirmation(
                    keys.confirmation,
                    transcript,
                    Role::relay,
                    relay_proof))
                return fail(Result::confirmation_failed);

            if (!authorized_now())
                return fail(Result::authorization_failed);

            if (!make_native_boundary_confirmation(
                    keys.confirmation,
                    transcript,
                    Role::acknowledgment,
                    acknowledgment))
                return fail(Result::confirmation_failed);

            if (wire.send(
                    Message::acknowledgment,
                    acknowledgment) !=
                NativeTransportResult::success)
                return fail(Result::wire_failure);

            if (!authorized_now())
                return fail(Result::authorization_failed);

            OPENSSL_cleanse(
                keys.confirmation.data(),
                keys.confirmation.size());

            // Boundary sends with the boundary-to-relay
            // key and receives with the opposite key.

            auto lifetime =
                make_native_boundary_authorization_lifetime(
                    p.authorization.binding.expires_at_unix_seconds,
                    session_expiry,
                    wall_clock,
                    std::move(authorization));

            if (!lifetime)
                return fail(Result::authorization_failed);

            auto session = std::unique_ptr<Session>(
                new Session(
                    std::exchange(fd_, -1),
                    std::move(keys.boundary_to_relay),
                    std::move(keys.relay_to_boundary),
                    NativeRecordDirection::boundary_to_relay,
                    lifetime->deadline,
                    std::move(lifetime->check)));

            if (!session->active())
                return fail(Result::authorization_failed);

            result_ = Result::success;
            return session;

        } catch (...) {
            return fail(Result::internal_error);
        }
    }

    void close() noexcept
    {
        used_ = true;

        if (fd_ >= 0) {
            const int fd = std::exchange(fd_, -1);
            static_cast<void>(::shutdown(fd, SHUT_RDWR));
            static_cast<void>(::close(fd));
        }
    }

private:
    std::unique_ptr<Session> fail(Result reason) noexcept
    {
        result_ = reason;
        close();
        return {};
    }

    int fd_{-1};
    bool used_{false};

    Result result_{Result::initialization_failed};
};

} // namespace aegis::control
