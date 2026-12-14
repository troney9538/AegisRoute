#pragma once

#include <aegis/crypto/hybrid_key_schedule.hpp>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <span>
#include <string_view>
#include <utility>

namespace aegis::crypto {

enum class HybridConfirmationSender : std::uint8_t {
    relay = 1,
    client = 2,
    relay_acknowledgment = 3
};

using HybridConfirmationTagV2 = std::array<std::uint8_t, 32>;

[[nodiscard]] inline bool derive_hybrid_confirmation_key_v2(
    const X25519SharedSecret& x25519_secret,
    const MlKem768SharedSecret& ml_kem_secret,
    const HybridTranscriptHash& transcript_hash,
    HkdfSha256Key& confirmation_key)
{
    SecureBuffer<x25519_shared_secret_size + ml_kem_768_shared_secret_size>
        combined{};
    auto* kem_start = std::copy_n(
        x25519_secret.data(), x25519_secret.size(), combined.data());
    std::copy_n(ml_kem_secret.data(), ml_kem_secret.size(), kem_start);

    constexpr std::string_view label = "AegisRoute/v2/confirmation-key";
    const std::span<const std::uint8_t> info{
        reinterpret_cast<const std::uint8_t*>(label.data()), label.size()};
    HkdfSha256Key candidate{};
    if (!hkdf_sha256_derive_key(
            {combined.data(), combined.size()}, transcript_hash, info, candidate))
        return false;

    confirmation_key = std::move(candidate);
    return true;
}

[[nodiscard]] inline bool make_hybrid_confirmation_v2(
    std::span<const std::uint8_t, 32> confirmation_key,
    std::span<const std::uint8_t, 32> transcript_hash,
    HybridConfirmationSender sender,
    HybridConfirmationTagV2& tag)
{
    if (sender != HybridConfirmationSender::relay &&
        sender != HybridConfirmationSender::client &&
        sender != HybridConfirmationSender::relay_acknowledgment)
        return false;

    constexpr std::string_view domain = "AegisRoute/v2/key-confirmation";
    std::array<std::uint8_t, domain.size() + 1 + 32> message{};
    auto role = std::copy(domain.begin(), domain.end(), message.begin());
    *role = static_cast<std::uint8_t>(sender);
    std::copy(transcript_hash.begin(), transcript_hash.end(), role + 1);

    HybridConfirmationTagV2 candidate{};
    unsigned int length = 0;
    if (HMAC(EVP_sha256(), confirmation_key.data(),
             static_cast<int>(confirmation_key.size()), message.data(),
             message.size(), candidate.data(), &length) == nullptr ||
        length != candidate.size())
        return false;

    tag = candidate;
    return true;
}

[[nodiscard]] inline bool verify_hybrid_confirmation_v2(
    std::span<const std::uint8_t, 32> confirmation_key,
    std::span<const std::uint8_t, 32> transcript_hash,
    HybridConfirmationSender sender,
    const HybridConfirmationTagV2& received)
{
    HybridConfirmationTagV2 expected{};
    return make_hybrid_confirmation_v2(
               confirmation_key, transcript_hash, sender, expected) &&
           CRYPTO_memcmp(expected.data(), received.data(), expected.size()) == 0;
}

} // namespace aegis::crypto
