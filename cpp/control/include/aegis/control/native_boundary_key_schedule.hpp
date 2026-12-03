#pragma once

#include <aegis/control/native_boundary_peer_proof.hpp>
#include <aegis/crypto/hybrid_key_schedule.hpp>
#include <aegis/crypto/secure_buffer.hpp>

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace aegis::control {

struct NativeBoundaryTrafficKeys {
    crypto::HkdfSha256Key relay_to_boundary{};
    crypto::HkdfSha256Key boundary_to_relay{};
    crypto::HkdfSha256Key confirmation{};
};

// Bind the terminal authorization, fresh challenge,
// and canonical handshake transcript to this transport.

[[nodiscard]] inline bool
compute_native_boundary_transcript_hash(
    const NativeTerminalBinding& binding,
    const NativeBoundaryChallenge& challenge,
    std::span<const std::uint8_t> handshake,
    crypto::HybridTranscriptHash& output)
{
    std::vector<std::uint8_t> canonical{};

    if (!encode_native_boundary_peer_proof(
            binding, challenge, handshake, canonical)) {
        return false;
    }

    constexpr std::string_view domain{
        "AegisRoute/NativeBoundaryTransport/v1"
    };

    std::vector<std::uint8_t> message(
        domain.begin(), domain.end());

    message.push_back(0);

    message.insert(
        message.end(),
        canonical.begin(),
        canonical.end());

    crypto::HybridTranscriptHash candidate{};
    unsigned int length = 0;

    if (EVP_Digest(
            message.data(),
            message.size(),
            candidate.data(),
            &length,
            EVP_sha256(),
            nullptr) != 1 ||
        length != candidate.size()) {
        return false;
    }

    output = candidate;
    return true;
}

// This operation derives keys only. It does not
// authenticate a peer or authorize socket activation.

[[nodiscard]] inline bool
derive_native_boundary_traffic_keys(
    const crypto::X25519SharedSecret& classical,
    const crypto::MlKem768SharedSecret& post_quantum,
    const crypto::HybridTranscriptHash& transcript,
    NativeBoundaryTrafficKeys& output)
{
    const auto nonzero = [](const auto& value) {
        return std::any_of(
            value.data(),
            value.data() + value.size(),
            [](std::uint8_t byte) {
                return byte != 0;
            });
    };

    if (!nonzero(classical) ||
        !nonzero(post_quantum) ||
        !nonzero(transcript)) {
        return false;
    }

    crypto::SecureBuffer<
        crypto::x25519_shared_secret_size +
        crypto::ml_kem_768_shared_secret_size
    > combined{};

    auto* next = std::copy_n(
        classical.data(),
        classical.size(),
        combined.data());

    std::copy_n(
        post_quantum.data(),
        post_quantum.size(),
        next);

    const auto derive =
        [&](std::string_view label,
            crypto::HkdfSha256Key& key) {
            return crypto::hkdf_sha256_derive_key(
                {combined.data(), combined.size()},
                transcript,
                {
                    reinterpret_cast<
                        const std::uint8_t*>(
                            label.data()),
                    label.size()
                },
                key);
        };

    NativeBoundaryTrafficKeys candidate{};

    if (!derive(
            "AegisRoute/Boundary/v1/relay-to-boundary",
            candidate.relay_to_boundary) ||
        !derive(
            "AegisRoute/Boundary/v1/boundary-to-relay",
            candidate.boundary_to_relay) ||
        !derive(
            "AegisRoute/Boundary/v1/confirmation",
            candidate.confirmation)) {
        return false;
    }

    output = std::move(candidate);
    return true;
}

} // namespace aegis::control
