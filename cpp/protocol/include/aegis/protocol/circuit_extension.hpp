#pragma once

#include <aegis/protocol/circuit_handshake.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace aegis::protocol {

inline constexpr std::size_t max_extension_relay_id_size{32};

struct CircuitExtendPayload
{
    std::string relay_id{};
    CircuitHandshakePublicKey client_public_key{};
};

struct CircuitExtendedPayload
{
    std::string relay_id{};
    CircuitHandshakePublicKey relay_public_key{};
};

using SerializedCircuitExtension =
    std::vector<std::uint8_t>;

[[nodiscard]]
bool serialize_circuit_extend(
    const CircuitExtendPayload& payload,
    SerializedCircuitExtension& output
);

[[nodiscard]]
bool deserialize_circuit_extend(
    std::span<const std::uint8_t> bytes,
    CircuitExtendPayload& payload
);

[[nodiscard]]
bool serialize_circuit_extended(
    const CircuitExtendedPayload& payload,
    SerializedCircuitExtension& output
);

[[nodiscard]]
bool deserialize_circuit_extended(
    std::span<const std::uint8_t> bytes,
    CircuitExtendedPayload& payload
);

} // namespace aegis::protocol
