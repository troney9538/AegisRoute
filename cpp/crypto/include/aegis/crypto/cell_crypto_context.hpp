#pragma once

#include <aegis/crypto/onion_layer.hpp>

#include <aegis/common/types.hpp>
#include <aegis/crypto/chacha20_poly1305.hpp>

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace aegis::crypto {

using CellAad = std::vector<std::uint8_t>;

[[nodiscard]]
CellAad make_cell_aad(
    std::uint8_t protocol_version,
    aegis::common::CircuitId circuit_id,
    aegis::common::SequenceNumber sequence_number,
    std::string_view relay_id
);

[[nodiscard]]
ChaCha20Poly1305Nonce make_cell_nonce(
    aegis::common::SequenceNumber sequence_number
);

enum class ExtensionDirection : std::uint8_t
{
    request = 1,
    reply = 2,
};

[[nodiscard]] inline CellAad make_extension_aad(
    std::uint8_t protocol_version,
    aegis::common::CircuitId circuit_id,
    aegis::common::SequenceNumber sequence_number,
    std::string_view relay_id,
    ExtensionDirection direction)
{
    auto aad = make_cell_aad(
        protocol_version, circuit_id, sequence_number, relay_id);

    // Separate extension control from application data and other controls.
    aad.push_back(0);
    constexpr std::string_view domain{"AEGIS-CIRCUIT-EXTENSION"};
    aad.insert(aad.end(), domain.begin(), domain.end());
    aad.push_back(static_cast<std::uint8_t>(direction));
    return aad;
}

[[nodiscard]] inline ChaCha20Poly1305Nonce make_extension_nonce(
    aegis::common::SequenceNumber sequence,
    ExtensionDirection direction)
{
    auto nonce = make_cell_nonce(sequence);
    nonce[0] = 'E';
    nonce[1] = 'X';
    nonce[3] = static_cast<std::uint8_t>(direction);
    return nonce;
}

[[nodiscard]] inline bool seal_extension_layer(
    const ChaCha20Poly1305Key& key,
    std::uint8_t version,
    aegis::common::CircuitId circuit,
    aegis::common::SequenceNumber sequence,
    std::string_view relay_id,
    ExtensionDirection direction,
    std::span<const std::uint8_t> plaintext,
    SerializedOnionLayer& wire)
{
    const auto nonce = make_extension_nonce(sequence, direction);
    const auto aad = make_extension_aad(version, circuit, sequence, relay_id, direction);
    OnionLayer layer{};
    return onion_layer_encrypt(key, nonce, plaintext, aad, layer) &&
        serialize_onion_layer(layer, wire);
}

[[nodiscard]] inline bool open_extension_layer(
    const ChaCha20Poly1305Key& key,
    std::uint8_t version,
    aegis::common::CircuitId circuit,
    aegis::common::SequenceNumber sequence,
    std::string_view relay_id,
    ExtensionDirection direction,
    std::span<const std::uint8_t> wire,
    std::vector<std::uint8_t>& plaintext)
{
    OnionLayer layer{};
    if (!deserialize_onion_layer(wire, layer) ||
        layer.nonce != make_extension_nonce(sequence, direction)) {
        return false;
    }

    const auto aad = make_extension_aad(version, circuit, sequence, relay_id, direction);
    return onion_layer_decrypt(key, layer, aad, plaintext);
}

} // namespace aegis::crypto
