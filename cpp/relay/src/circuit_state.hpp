#pragma once

#include <aegis/common/types.hpp>
#include <aegis/crypto/hop_key.hpp>
#include <aegis/crypto/x25519.hpp>

#include <cstddef>
#include <optional>
#include <string>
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

struct DownstreamCircuit
{
    std::string relay_id{};
    aegis::common::CircuitId circuit_id{0};
};

struct CircuitState
{
    aegis::common::CircuitId circuit_id{0};

    std::optional<DownstreamCircuit> downstream{};

    ExtensionState extension_state{ExtensionState::idle};

    aegis::crypto::X25519KeyPair ephemeral_key_pair{};

    aegis::crypto::HopKey hop_key{};

    // New authenticated hybrid handshake lifecycle.
    // Legacy established flag remains during controlled migration.
    HandshakeState handshake_state{HandshakeState::created};

    bool established{false};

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

    [[nodiscard]]
    bool begin_extension() noexcept
    {
        if (!established ||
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
