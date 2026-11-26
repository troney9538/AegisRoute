#pragma once

#include <aegis/protocol/circuit_handshake.hpp>

#include <algorithm>

namespace aegis::protocol {

struct CircuitCreatedV2Payload {
    CircuitHandshakePublicKey relay_x25519_public_key{};
    std::array<std::uint8_t, 1088> ml_kem_768_ciphertext{};
    std::array<std::uint8_t, 64> ed25519_signature{};
    std::array<std::uint8_t, 3309> ml_dsa_65_signature{};
    std::array<std::uint8_t, 32> relay_confirmation{};
};

inline constexpr std::size_t circuit_created_v2_payload_size =
    circuit_handshake_public_key_size + 1088 + 64 + 3309 + 32;

using SerializedCircuitCreatedV2 =
    std::array<std::uint8_t, circuit_created_v2_payload_size>;

[[nodiscard]] inline SerializedCircuitCreatedV2 serialize_circuit_created_v2(
    const CircuitCreatedV2Payload& payload)
{
    SerializedCircuitCreatedV2 bytes{};
    auto next = bytes.begin();
    const auto append = [&next](const auto& field) {
        next = std::copy(field.begin(), field.end(), next);
    };

    append(payload.relay_x25519_public_key);
    append(payload.ml_kem_768_ciphertext);
    append(payload.ed25519_signature);
    append(payload.ml_dsa_65_signature);
    append(payload.relay_confirmation);
    return bytes;
}

[[nodiscard]] inline bool deserialize_circuit_created_v2(
    std::span<const std::uint8_t> bytes, CircuitCreatedV2Payload& payload)
{
    if (bytes.size() != circuit_created_v2_payload_size)
        return false;

    const auto read = [&bytes](auto& field) {
        std::copy_n(bytes.begin(), field.size(), field.begin());
        bytes = bytes.subspan(field.size());
    };

    read(payload.relay_x25519_public_key);
    read(payload.ml_kem_768_ciphertext);
    read(payload.ed25519_signature);
    read(payload.ml_dsa_65_signature);
    read(payload.relay_confirmation);
    return true;
}

} // namespace aegis::protocol
