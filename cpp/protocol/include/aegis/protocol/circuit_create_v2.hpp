#pragma once

#include <aegis/protocol/circuit_handshake.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace aegis::protocol {

inline constexpr std::size_t circuit_create_v2_kem_public_key_size = 1184;
inline constexpr std::size_t circuit_create_v2_payload_size =
    circuit_handshake_public_key_size + circuit_create_v2_kem_public_key_size;

struct CircuitCreateV2Payload {
    CircuitHandshakePublicKey client_x25519_public_key{};
    std::array<std::uint8_t, circuit_create_v2_kem_public_key_size>
        client_ml_kem_768_public_key{};
};

using SerializedCircuitCreateV2 =
    std::array<std::uint8_t, circuit_create_v2_payload_size>;

[[nodiscard]] inline SerializedCircuitCreateV2 serialize_circuit_create_v2(
    const CircuitCreateV2Payload& payload)
{
    SerializedCircuitCreateV2 bytes{};
    const auto kem_begin = std::copy(
        payload.client_x25519_public_key.begin(),
        payload.client_x25519_public_key.end(),
        bytes.begin());
    std::copy(payload.client_ml_kem_768_public_key.begin(),
              payload.client_ml_kem_768_public_key.end(), kem_begin);
    return bytes;
}

[[nodiscard]] inline bool deserialize_circuit_create_v2(
    std::span<const std::uint8_t> bytes, CircuitCreateV2Payload& payload)
{
    if (bytes.size() != circuit_create_v2_payload_size)
        return false;

    std::copy_n(bytes.begin(), circuit_handshake_public_key_size,
                payload.client_x25519_public_key.begin());
    const auto kem = bytes.subspan(circuit_handshake_public_key_size);
    std::copy(kem.begin(), kem.end(), payload.client_ml_kem_768_public_key.begin());
    return true;
}

} // namespace aegis::protocol
