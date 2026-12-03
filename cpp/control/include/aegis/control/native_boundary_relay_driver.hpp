#pragma once

#include <aegis/control/native_boundary_authorization_lifetime.hpp>

#include <aegis/control/native_boundary_activation.hpp>
#include <aegis/control/native_boundary_handshake_transport.hpp>

#include <algorithm>
#include <chrono>
#include <functional>
#include <memory>
#include <span>
#include <vector>

namespace aegis::control {

struct NativeBoundaryRelayHandshakeParameters {
    SignedNativeTerminalAuthorization authorization;
    NativeTerminalTrustContext trusted;
    std::uint64_t circuit_id;
    ExtensionGrantDirection direction;
    crypto::HybridPublicKeys boundary_keys;
};

struct NativeBoundaryRelayExchange {
    std::vector<std::uint8_t> transcript;
    crypto::HybridSignature boundary_signature;
    crypto::X25519SharedSecret classical;
    crypto::MlKem768SharedSecret pq;
    std::vector<std::uint8_t> relay_identity_proof;
};

enum class NativeBoundaryRelayDriverResult {
    success,
    invalid_configuration,
    initialization_failed,
    wire_failure,
    authentication_failed,
    confirmation_failed,
    authorization_failed,
    internal_error
};

class NativeBoundaryRelayDriver final {
public:
    using Clock = std::chrono::steady_clock;
    using Session = NativeBoundarySession;
    using Result = NativeBoundaryRelayDriverResult;
    using Message = NativeBoundaryHandshakeMessage;
    using Bytes = std::vector<std::uint8_t>;

    // These callbacks are trusted local cryptographic
    // operations, never remote authorization decisions.

    using BuildHello = std::function<bool(
        const NativeBoundaryChallenge&,
        Bytes&)>;

    using ProcessBoundaryHello = std::function<bool(
        const NativeBoundaryChallenge&,
        std::span<const std::uint8_t>,
        std::span<const std::uint8_t>,
        NativeBoundaryRelayExchange&)>;

    using WallClock = std::function<std::uint64_t()>;

    explicit NativeBoundaryRelayDriver(
        int owned_fd) noexcept
        : activation_(owned_fd)
    {}

    NativeBoundaryRelayDriver(
        const NativeBoundaryRelayDriver&) = delete;

    NativeBoundaryRelayDriver& operator=(
        const NativeBoundaryRelayDriver&) = delete;

    [[nodiscard]]
    Result result() const noexcept
    {
        return result_;
    }

    [[nodiscard]]
    std::unique_ptr<Session> establish(
        const NativeBoundaryRelayHandshakeParameters& parameters,
        const BuildHello& build_hello,
        const ProcessBoundaryHello& process_hello,
        const WallClock& wall_clock,
        Clock::time_point session_expiry,
        Session::AuthorizationCheck authorization)
    {
        if (used_)
            return fail(Result::invalid_configuration);

        used_ = true;

        try {
            if (!build_hello ||
                !process_hello ||
                !wall_clock ||
                !authorization ||
                parameters.circuit_id == 0 ||
                Clock::now() >= session_expiry)
                return fail(
                    Result::invalid_configuration);

            if (!authorization())
                return fail(
                    Result::authorization_failed);

            const auto deadline =
                Clock::now() +
                std::chrono::seconds{10};

            auto challenge = activation_.begin();

            if (!challenge)
                return fail(
                    Result::initialization_failed);

            NativeBoundaryHandshakeTransport wire(
                activation_.handshake_socket(),
                deadline);

            if (!wire.active())
                return fail(
                    Result::initialization_failed);

            Bytes relay_hello{};
            Bytes boundary_hello{};
            Bytes incoming{};

            if (!build_hello(
                    *challenge, relay_hello))
                return fail(
                    Result::initialization_failed);

            if (wire.send(
                    Message::relay_hello,
                    relay_hello) !=
                NativeTransportResult::success)
                return fail(Result::wire_failure);

            if (wire.receive(
                    Message::boundary_hello,
                    boundary_hello) !=
                NativeTransportResult::success)
                return fail(Result::wire_failure);

            NativeBoundaryRelayExchange exchange{};

            struct ExchangeCleanup {
                NativeBoundaryRelayExchange& value;

                ~ExchangeCleanup()
                {
                    OPENSSL_cleanse(
                        value.classical.data(),
                        value.classical.size());

                    OPENSSL_cleanse(
                        value.pq.data(),
                        value.pq.size());
                }
            } exchange_cleanup{exchange};

            if (!process_hello(
                    *challenge,
                    relay_hello,
                    boundary_hello,
                    exchange))
                return fail(
                    Result::authentication_failed);

            const auto wall_now = wall_clock();

            if (wall_now == 0 ||
                !authorization())
                return fail(
                    Result::authorization_failed);

            if (!activation_.authenticate_boundary(
                    parameters.authorization,
                    parameters.trusted,
                    parameters.circuit_id,
                    parameters.direction,
                    parameters.boundary_keys,
                    exchange.transcript,
                    exchange.boundary_signature,
                    exchange.classical,
                    exchange.pq,
                    wall_now))
                return fail(
                    Result::authentication_failed);

            // Shared secrets are no longer required
            // after traffic-key derivation.

            OPENSSL_cleanse(
                exchange.classical.data(),
                exchange.classical.size());

            OPENSSL_cleanse(
                exchange.pq.data(),
                exchange.pq.size());

            if (wire.send(
                    Message::relay_identity_proof,
                    exchange.relay_identity_proof) !=
                NativeTransportResult::success)
                return fail(Result::wire_failure);

            if (wire.receive(
                    Message::boundary_confirmation,
                    incoming) !=
                NativeTransportResult::success)
                return fail(Result::wire_failure);

            NativeBoundaryConfirmation boundary_proof{};
            NativeBoundaryConfirmation relay_proof{};
            NativeBoundaryConfirmation acknowledgment{};

            if (!decode_confirmation(
                    incoming, boundary_proof))
                return fail(
                    Result::confirmation_failed);

            if (!activation_.confirm_relay(
                    boundary_proof,
                    relay_proof))
                return fail(
                    Result::confirmation_failed);

            if (wire.send(
                    Message::relay_confirmation,
                    relay_proof) !=
                NativeTransportResult::success)
                return fail(Result::wire_failure);

            if (wire.receive(
                    Message::acknowledgment,
                    incoming) !=
                NativeTransportResult::success)
                return fail(Result::wire_failure);

            if (!decode_confirmation(
                    incoming, acknowledgment) ||
                !activation_.finish(
                    acknowledgment))
                return fail(
                    Result::confirmation_failed);

            if (Clock::now() >= deadline ||
                !authorization())
                return fail(
                    Result::authorization_failed);

            const auto final_wall = wall_clock();

            if (final_wall == 0 ||
                final_wall >=
                    parameters.authorization.binding
                        .expires_at_unix_seconds)
                return fail(
                    Result::authorization_failed);

            auto lifetime =
                make_native_boundary_authorization_lifetime(
                    parameters.authorization.binding
                        .expires_at_unix_seconds,
                    session_expiry,
                    wall_clock,
                    std::move(authorization));

            if (!lifetime)
                return fail(Result::authorization_failed);

            auto session = activation_.activate(
                lifetime->deadline,
                std::move(lifetime->check));

            if (!session)
                return fail(
                    Result::authorization_failed);

            result_ = Result::success;
            return session;

        } catch (...) {
            return fail(Result::internal_error);
        }
    }

private:
    [[nodiscard]]
    static bool decode_confirmation(
        std::span<const std::uint8_t> input,
        NativeBoundaryConfirmation& output)
        noexcept
    {
        if (input.size() != output.size())
            return false;

        std::copy(
            input.begin(),
            input.end(),
            output.begin());

        return true;
    }

    std::unique_ptr<Session> fail(
        Result reason) noexcept
    {
        activation_.close();
        result_ = reason;
        return {};
    }

    NativeBoundaryActivation activation_;
    bool used_{false};

    Result result_{
        Result::initialization_failed
    };
};

} // namespace aegis::control
