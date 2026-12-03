#pragma once

#include <aegis/control/native_boundary_key_schedule.hpp>

#include <openssl/hmac.h>
#include <openssl/crypto.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <string_view>
#include <vector>

namespace aegis::control {

enum class NativeBoundaryConfirmationRole : std::uint8_t {
    relay = 1,
    boundary = 2,
    acknowledgment = 3
};

using NativeBoundaryConfirmation =
    std::array<std::uint8_t, 32>;

[[nodiscard]] inline bool
make_native_boundary_confirmation(
    const crypto::HkdfSha256Key& key,
    const crypto::HybridTranscriptHash& transcript,
    NativeBoundaryConfirmationRole role,
    NativeBoundaryConfirmation& output)
{
    if (role != NativeBoundaryConfirmationRole::relay &&
        role != NativeBoundaryConfirmationRole::boundary &&
        role != NativeBoundaryConfirmationRole::acknowledgment) {
        return false;
    }

    const auto nonzero = [](const auto& value) {
        return std::any_of(
            value.data(),
            value.data() + value.size(),
            [](std::uint8_t byte) {
                return byte != 0;
            });
    };

    if (!nonzero(key) || !nonzero(transcript)) {
        return false;
    }

    constexpr std::string_view domain{
        "AegisRoute/NativeBoundaryConfirmation/v1"
    };

    std::vector<std::uint8_t> message(
        domain.begin(), domain.end());

    message.push_back(0);
    message.push_back(static_cast<std::uint8_t>(role));

    message.insert(
        message.end(),
        transcript.begin(),
        transcript.end());

    NativeBoundaryConfirmation candidate{};
    unsigned int length = 0;

    if (HMAC(
            EVP_sha256(),
            key.data(),
            static_cast<int>(key.size()),
            message.data(),
            message.size(),
            candidate.data(),
            &length) == nullptr ||
        length != candidate.size()) {

        OPENSSL_cleanse(
            candidate.data(), candidate.size());

        return false;
    }

    output = candidate;

    OPENSSL_cleanse(
        candidate.data(), candidate.size());

    return true;
}

[[nodiscard]] inline bool
verify_native_boundary_confirmation(
    const crypto::HkdfSha256Key& key,
    const crypto::HybridTranscriptHash& transcript,
    NativeBoundaryConfirmationRole expected_role,
    const NativeBoundaryConfirmation& received)
{
    NativeBoundaryConfirmation expected{};

    if (!make_native_boundary_confirmation(
            key, transcript, expected_role, expected)) {
        return false;
    }

    const bool valid =
        CRYPTO_memcmp(
            expected.data(),
            received.data(),
            expected.size()) == 0;

    OPENSSL_cleanse(
        expected.data(), expected.size());

    return valid;
}

} // namespace aegis::control
