#pragma once

#include <aegis/crypto/hybrid_confirmation_v2.hpp>
#include <chrono>

#include <aegis/common/types.hpp>
#include <aegis/crypto/hop_key.hpp>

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

    std::optional<DownstreamCircuit> downstream{};

    ExtensionState extension_state{ExtensionState::idle};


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
