#pragma once

#include <aegis/protocol/recursive_retirement.hpp>
#include <aegis/protocol/authenticated_retirement.hpp>
#include <aegis/crypto/onion_layer.hpp>
#include <aegis/crypto/hop_key.hpp>

#include <openssl/crypto.h>

#include <string_view>
#include <vector>

namespace aegis::protocol {

[[nodiscard]] inline bool open_encrypted_retirement(
    const Cell& cell,
    std::string_view relay_id,
    const crypto::HopKey& key,
    RecursiveRetirementEnvelope& output)
{
    output = {};

    if (cell.header.protocol_version !=
            hybrid_protocol_version ||
        cell.header.message_type !=
            MessageType::circuit_retire ||
        cell.header.flags != 0 ||
        cell.header.circuit_id == 0 ||
        cell.header.sequence_number == 0 ||
        relay_id.empty()) {
        return false;
    }

    crypto::OnionLayer layer{};

    if (!crypto::deserialize_onion_layer(
            cell.payload, layer) ||
        layer.nonce != crypto::make_cell_nonce(
            cell.header.sequence_number)) {
        return false;
    }

    auto aad = crypto::make_cell_aad(
        cell.header.protocol_version,
        cell.header.circuit_id,
        cell.header.sequence_number,
        relay_id);

    constexpr std::string_view domain{
        "AegisRoute/v1/recursive-retirement"
    };

    aad.insert(
        aad.begin(), domain.begin(), domain.end());

    std::vector<std::uint8_t> plaintext{};

    if (!crypto::onion_layer_decrypt(
            key, layer, aad, plaintext)) {
        if (!plaintext.empty())
            OPENSSL_cleanse(
                plaintext.data(), plaintext.size());

        return false;
    }

    RecursiveRetirementEnvelope candidate{};

    const bool valid =
        deserialize_recursive_retirement(
            plaintext, candidate) &&
        candidate.local.header.circuit_id ==
            cell.header.circuit_id &&
        candidate.local.header.sequence_number ==
            cell.header.sequence_number &&
        verify_authenticated_retirement(
            candidate.local, relay_id, key);

    if (!plaintext.empty())
        OPENSSL_cleanse(
            plaintext.data(), plaintext.size());

    if (!valid)
        return false;

    output = std::move(candidate);

    return true;
}

} // namespace aegis::protocol
