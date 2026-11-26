#pragma once

#include <aegis/crypto/cell_crypto_context.hpp>
#include <aegis/crypto/hop_key.hpp>
#include <aegis/protocol/cell.hpp>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <array>
#include <string_view>

namespace aegis::relay {

inline bool verify_retirement(
    const aegis::protocol::Cell& cell,
    std::string_view relay_id,
    const aegis::crypto::HopKey& key)
{
    constexpr std::string_view domain{"AegisRoute/v1/circuit-destroy"};
    std::array<unsigned char, 32> expected{};
    if (cell.header.flags != 0 || cell.payload.size() != expected.size()) {
        return false;
    }

    auto context = aegis::crypto::make_cell_aad(
        cell.header.protocol_version,
        cell.header.circuit_id,
        cell.header.sequence_number,
        relay_id);
    context.insert(context.begin(), domain.begin(), domain.end());

    unsigned int length{};
    return HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()),
                context.data(), context.size(), expected.data(), &length) != nullptr &&
        length == expected.size() &&
        CRYPTO_memcmp(expected.data(), cell.payload.data(), expected.size()) == 0;
}

} // namespace aegis::relay
