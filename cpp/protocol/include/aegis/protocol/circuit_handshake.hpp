#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace aegis::protocol {

inline constexpr std::size_t circuit_handshake_public_key_size{32};

using CircuitHandshakePublicKey =
    std::array<
        std::uint8_t,
        circuit_handshake_public_key_size
    >;

struct CircuitCreatePayload
{
    CircuitHandshakePublicKey client_public_key{};
};

struct CircuitCreatedPayload
{
    CircuitHandshakePublicKey relay_public_key{};
};

using SerializedCircuitCreate =
    std::array<
        std::uint8_t,
        circuit_handshake_public_key_size
    >;

using SerializedCircuitCreated =
    std::array<
        std::uint8_t,
        circuit_handshake_public_key_size
    >;

[[nodiscard]]
SerializedCircuitCreate serialize_circuit_create(
    const CircuitCreatePayload& payload
);

[[nodiscard]]
bool deserialize_circuit_create(
    std::span<const std::uint8_t> bytes,
    CircuitCreatePayload& payload
);

[[nodiscard]]
SerializedCircuitCreated serialize_circuit_created(
    const CircuitCreatedPayload& payload
);

[[nodiscard]]
bool deserialize_circuit_created(
    std::span<const std::uint8_t> bytes,
    CircuitCreatedPayload& payload
);

} // namespace aegis::protocol
