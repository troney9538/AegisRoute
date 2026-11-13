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

struct DownstreamCircuit
{
    std::string relay_id{};
    aegis::common::CircuitId circuit_id{0};
};

struct CircuitState
{
    aegis::common::CircuitId circuit_id{0};

    std::optional<DownstreamCircuit> downstream{};

    aegis::crypto::X25519KeyPair ephemeral_key_pair{};

    aegis::crypto::HopKey hop_key{};

    bool established{false};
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
