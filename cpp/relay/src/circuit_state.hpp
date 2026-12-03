#pragma once

#include <aegis/crypto/hybrid_confirmation_v2.hpp>
#include <chrono>

#include <aegis/common/types.hpp>
#include <aegis/crypto/hop_key.hpp>
#include <aegis/crypto/hybrid_signature.hpp>
#include <aegis/control/native_terminal_authorization.hpp>
#include <aegis/control/native_boundary_session.hpp>
#include <memory>

#include <cstddef>
#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>

namespace aegis::relay {

enum class ExtensionState
{
    idle,
    pending,
    established
};

enum class HandshakeState
{
    created,
    hybrid_handshake_pending,
    relay_identity_verified,
    key_confirmation_pending,
    established,
    failed
};

enum class CircuitDirection : std::uint8_t
{
    forward = 1,
    returning = 2
};

// This structure records a binding after external
// cryptographic authorization. It does not itself
// authenticate an extension grant.
struct AuthorizedDownstreamBinding
{
    std::string relay_id{};
    std::string instance_id{};
    std::string address{};
    std::uint16_t port{0};
    aegis::common::CircuitId circuit_id{0};
    std::uint64_t inventory_generation{0};
    CircuitDirection direction{CircuitDirection::forward};

    // Local circuit ID authenticated by the signed grant.
    // Zero is reserved for the existing compatibility binding.
    aegis::common::CircuitId incoming_circuit_id{0};

    [[nodiscard]]
    bool structurally_valid() const noexcept
    {
        return !relay_id.empty() &&
            !instance_id.empty() &&
            !address.empty() &&
            port != 0 &&
            circuit_id != 0 &&
            inventory_generation != 0 &&
            (direction == CircuitDirection::forward ||
             direction == CircuitDirection::returning);
    }

    bool operator==(
        const AuthorizedDownstreamBinding&) const = default;
};

struct DownstreamCircuit
{
    std::string relay_id{};
    aegis::common::CircuitId circuit_id{0};

    std::optional<AuthorizedDownstreamBinding>
        authorized_binding{};
};

struct PendingHybridConfirmation
{
    using Clock = std::chrono::steady_clock;

    aegis::common::SequenceNumber sequence{0};
    Clock::time_point expires_at{};
    aegis::crypto::HybridConfirmationTagV2 expected_client_tag{};
    aegis::crypto::HybridConfirmationTagV2 acknowledgment{};

    [[nodiscard]]
    bool matches(aegis::common::SequenceNumber received_sequence,
                 std::span<const std::uint8_t> received_tag,
                 Clock::time_point now) const noexcept
    {
        return now < expires_at &&
            received_sequence == sequence &&
            received_tag.size() == expected_client_tag.size() &&
            CRYPTO_memcmp(received_tag.data(), expected_client_tag.data(),
                          expected_client_tag.size()) == 0;
    }
};

struct CircuitState
{
    aegis::common::CircuitId circuit_id{0};

    // Retained only after authenticated native admission.
    std::string native_initiator_id{};

    // Authenticated opaque reference for this hop only.
    std::array<std::uint8_t, 32> native_session_reference{};

    std::optional<aegis::crypto::HybridPublicKeys>
        native_initiator_keys{};

    [[nodiscard]]
    bool matches_native_initiator(
        std::string_view identity,
        const aegis::crypto::HybridPublicKeys& keys
    ) const noexcept
    {
        return !native_initiator_id.empty() &&
            native_initiator_id == identity &&
            native_initiator_keys.has_value() &&
            native_initiator_keys->ed25519 ==
                keys.ed25519 &&
            native_initiator_keys->ml_dsa_65 ==
                keys.ml_dsa_65;
    }

    std::optional<
        aegis::control::SignedNativeTerminalAuthorization>
        native_terminal_authorization{};

    [[nodiscard]]
    bool is_native_terminal() const noexcept
    {
        return native_terminal_authorization.has_value();
    }


private:
    std::unique_ptr<aegis::control::NativeBoundarySession>
        native_boundary_session_{};

    bool native_boundary_session_consumed_{false};

public:
    // The supplied session must originate from the authenticated
    // boundary driver for this exact terminal authorization.
    // This ownership method is not an authentication primitive.

    [[nodiscard]]
    bool attach_native_boundary_session(
        const aegis::control::SignedNativeTerminalAuthorization&
            authorization,
        std::unique_ptr<aegis::control::NativeBoundarySession>
            session)
    {
        if (!established ||
            handshake_state != HandshakeState::established ||
            !native_terminal_authorization ||
            native_boundary_session_consumed_ ||
            native_boundary_session_ ||
            downstream ||
            extension_state != ExtensionState::idle ||
            !session ||
            !session->active()) {
            return false;
        }

        const auto& retained =
            *native_terminal_authorization;

        if (retained.binding.circuit_id != circuit_id ||
            authorization.binding != retained.binding ||
            authorization.signature.ed25519 !=
                retained.signature.ed25519 ||
            authorization.signature.ml_dsa_65 !=
                retained.signature.ml_dsa_65) {
            return false;
        }

        native_boundary_session_ = std::move(session);
        native_boundary_session_consumed_ = true;

        return true;
    }

    [[nodiscard]]
    aegis::control::NativeBoundarySession*
    active_native_boundary_session()
    {
        if (!established ||
            handshake_state != HandshakeState::established ||
            !is_native_terminal() ||
            !native_boundary_session_) {
            return nullptr;
        }

        if (!native_boundary_session_->active()) {
            native_boundary_session_.reset();
            return nullptr;
        }

        return native_boundary_session_.get();
    }

    void retire_native_boundary_session() noexcept
    {
        if (native_boundary_session_) {
            native_boundary_session_->close();
            native_boundary_session_.reset();
        }

        // Reconnection requires a fresh authorized circuit.
        native_boundary_session_consumed_ = true;
    }

    std::optional<DownstreamCircuit> downstream{};

    ExtensionState extension_state{ExtensionState::idle};
    aegis::common::SequenceNumber last_extension_sequence{0};
    std::optional<aegis::common::SequenceNumber> pending_extension_handshake_sequence{};


    std::optional<AuthorizedDownstreamBinding>
        pending_authorized_binding{};

    std::optional<aegis::common::SequenceNumber>
        last_authenticated_data_sequence{};

    // Invoke only after successful AEAD authentication.
    [[nodiscard]]
    bool consume_authenticated_data_sequence(
        aegis::common::SequenceNumber sequence) noexcept
    {
        if (!established ||
            (last_authenticated_data_sequence &&
             sequence <= *last_authenticated_data_sequence)) {
            return false;
        }

        last_authenticated_data_sequence = sequence;
        return true;
    }

    aegis::crypto::HopKey hop_key{};

    // New authenticated hybrid handshake lifecycle.
    // Legacy established flag remains during controlled migration.
    HandshakeState handshake_state{HandshakeState::created};

    bool established{false};
    std::optional<PendingHybridConfirmation> pending_hybrid{};

    [[nodiscard]]
    bool transition_handshake(
        const HandshakeState next) noexcept
    {
        if (next == HandshakeState::failed) {
            if (handshake_state == HandshakeState::failed ||
                handshake_state == HandshakeState::established) {
                return false;
            }

            handshake_state = HandshakeState::failed;
            return true;
        }

        bool allowed{false};

        switch (handshake_state) {
        case HandshakeState::created:
            allowed =
                next == HandshakeState::hybrid_handshake_pending;
            break;

        case HandshakeState::hybrid_handshake_pending:
            allowed =
                next == HandshakeState::relay_identity_verified;
            break;

        case HandshakeState::relay_identity_verified:
            allowed =
                next == HandshakeState::key_confirmation_pending;
            break;

        case HandshakeState::key_confirmation_pending:
            allowed =
                next == HandshakeState::established;
            break;

        case HandshakeState::established:
        case HandshakeState::failed:
            return false;
        }

        if (!allowed) {
            return false;
        }

        handshake_state = next;
        return true;
    }

    // Call only after the extension request has authenticated successfully.
    [[nodiscard]]
    bool consume_extension_sequence(
        aegis::common::SequenceNumber sequence) noexcept
    {
        if (!established || handshake_state != HandshakeState::established ||
            sequence <= last_extension_sequence) {
            return false;
        }

        last_extension_sequence = sequence;
        return true;
    }

    [[nodiscard]]
    bool begin_extension() noexcept
    {
        if (!established ||
            is_native_terminal() ||
            extension_state != ExtensionState::idle ||
            downstream.has_value()) {
            return false;
        }

        extension_state = ExtensionState::pending;
        return true;
    }

    [[nodiscard]]
    bool commit_extension(DownstreamCircuit next)
    {
        if (!established ||
            is_native_terminal() ||
            extension_state != ExtensionState::pending ||
            downstream.has_value() ||
            next.relay_id.empty() ||
            next.circuit_id == 0) {
            return false;
        }

        downstream = std::move(next);
        extension_state = ExtensionState::established;
        return true;
    }

    // Native forwarding must never fall back to a
    // process-wide endpoint when this binding is absent.
    [[nodiscard]]
    const AuthorizedDownstreamBinding*
    native_forwarding_target() const noexcept
    {
        if (!established ||
            is_native_terminal() ||
            handshake_state != HandshakeState::established ||
            extension_state != ExtensionState::established ||
            !downstream ||
            !downstream->authorized_binding) {
            return nullptr;
        }

        const auto& binding =
            *downstream->authorized_binding;

        if (!binding.structurally_valid() ||
            binding.relay_id != downstream->relay_id ||
            binding.circuit_id != downstream->circuit_id ||
            (binding.incoming_circuit_id == 0
                ? binding.circuit_id != circuit_id
                : binding.incoming_circuit_id != circuit_id)) {
            return nullptr;
        }

        return &binding;
    }

    // The caller must first verify the signed grant,
    // endpoint, direction, instance and key confirmation.
    [[nodiscard]]
    bool commit_authorized_extension(
        AuthorizedDownstreamBinding binding)
    {
        if (!established ||
            handshake_state != HandshakeState::established ||
            !binding.structurally_valid() ||
            (binding.incoming_circuit_id == 0
                ? binding.circuit_id != circuit_id
                : binding.incoming_circuit_id != circuit_id)) {
            return false;
        }

        DownstreamCircuit next{};
        next.relay_id = binding.relay_id;
        next.circuit_id = binding.circuit_id;
        next.authorized_binding = std::move(binding);

        return commit_extension(std::move(next));
    }

    [[nodiscard]]
    bool abort_extension() noexcept
    {
        if (extension_state != ExtensionState::pending ||
            downstream.has_value()) {
            return false;
        }

        extension_state = ExtensionState::idle;
        return true;
    }
};

class CircuitStateTable
{
public:
    [[nodiscard]]
    bool contains(
        aegis::common::CircuitId circuit_id
    ) const noexcept
    {
        return circuits_.contains(circuit_id);
    }

    [[nodiscard]]
    CircuitState* find(
        aegis::common::CircuitId circuit_id
    ) noexcept
    {
        const auto iterator =
            circuits_.find(circuit_id);

        if (iterator == circuits_.end()) {
            return nullptr;
        }

        return &iterator->second;
    }

    [[nodiscard]]
    const CircuitState* find(
        aegis::common::CircuitId circuit_id
    ) const noexcept
    {
        const auto iterator =
            circuits_.find(circuit_id);

        if (iterator == circuits_.end()) {
            return nullptr;
        }

        return &iterator->second;
    }

    [[nodiscard]]
    std::size_t prune_pending(PendingHybridConfirmation::Clock::time_point now)
    {
        std::size_t remaining = 0;
        for (auto iterator = circuits_.begin(); iterator != circuits_.end();) {
            const auto& pending = iterator->second.pending_hybrid;
            if (pending && now >= pending->expires_at) {
                iterator = circuits_.erase(iterator);
            } else {
                if (pending)
                    ++remaining;
                ++iterator;
            }
        }
        return remaining;
    }

    [[nodiscard]]
    bool insert(CircuitState state)
    {
        const auto [iterator, inserted] =
            circuits_.emplace(
                state.circuit_id,
                std::move(state)
            );

        (void)iterator;
        return inserted;
    }

    [[nodiscard]]
    bool erase(
        aegis::common::CircuitId circuit_id
    ) noexcept
    {
        return circuits_.erase(circuit_id) == 1U;
    }

    [[nodiscard]]
    std::size_t size() const noexcept
    {
        return circuits_.size();
    }

private:
    std::unordered_map<
        aegis::common::CircuitId,
        CircuitState
    > circuits_{};
};

} // namespace aegis::relay
