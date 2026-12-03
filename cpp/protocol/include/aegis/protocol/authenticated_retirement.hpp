#pragma once

#include <aegis/crypto/cell_crypto_context.hpp>
#include <aegis/crypto/hop_key.hpp>
#include <aegis/protocol/cell.hpp>
#include <aegis/protocol/constants.hpp>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <array>
#include <string_view>

namespace aegis::protocol {

using RetirementMac = std::array<unsigned char, 32>;

[[nodiscard]] inline bool calculate_retirement_mac(
    const Cell& cell,
    std::string_view relay_id,
    const crypto::HopKey& key,
    RetirementMac& output)
{
    if (cell.header.message_type != MessageType::circuit_destroy ||
        cell.header.flags != 0 ||
        cell.header.circuit_id == 0 ||
        cell.header.sequence_number == 0 ||
        relay_id.empty()) {
        return false;
    }

    constexpr std::string_view domain{
        "AegisRoute/v1/circuit-destroy"
    };

    auto context = crypto::make_cell_aad(
        cell.header.protocol_version,
        cell.header.circuit_id,
        cell.header.sequence_number,
        relay_id);

    context.insert(
        context.begin(), domain.begin(), domain.end());

    RetirementMac candidate{};
    unsigned int length{};

    const bool success =
        HMAC(
            EVP_sha256(),
            key.data(),
            static_cast<int>(key.size()),
            context.data(),
            context.size(),
            candidate.data(),
            &length) != nullptr &&
        length == candidate.size();

    if (success)
        output = candidate;

    OPENSSL_cleanse(candidate.data(), candidate.size());

    return success;
}

[[nodiscard]] inline bool build_authenticated_retirement(
    common::CircuitId circuit_id,
    common::SequenceNumber sequence,
    std::string_view relay_id,
    const crypto::HopKey& key,
    Cell& output)
{
    output = Cell{};

    if (sequence == 0)
        return false;

    Cell candidate{};

    candidate.header.protocol_version =
        hybrid_protocol_version;

    candidate.header.message_type =
        MessageType::circuit_destroy;

    candidate.header.circuit_id = circuit_id;
    candidate.header.sequence_number = sequence;

    RetirementMac mac{};

    if (!calculate_retirement_mac(
            candidate, relay_id, key, mac)) {
        return false;
    }

    candidate.payload.assign(mac.begin(), mac.end());

    OPENSSL_cleanse(mac.data(), mac.size());

    output = std::move(candidate);

    return true;
}

[[nodiscard]] inline bool verify_authenticated_retirement(
    const Cell& cell,
    std::string_view relay_id,
    const crypto::HopKey& key)
{
    RetirementMac expected{};

    if (cell.payload.size() != expected.size() ||
        !calculate_retirement_mac(
            cell, relay_id, key, expected)) {
        return false;
    }

    const bool valid =
        CRYPTO_memcmp(
            expected.data(),
            cell.payload.data(),
            expected.size()) == 0;

    OPENSSL_cleanse(expected.data(), expected.size());

    return valid;
}

} // namespace aegis::protocol
