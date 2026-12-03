#pragma once

#include <aegis/control/native_terminal_authorization.hpp>

#include <algorithm>
#include <array>
#include <span>
#include <string_view>
#include <vector>

namespace aegis::control {

using NativeBoundaryChallenge =
    std::array<std::uint8_t, 32>;

[[nodiscard]] inline bool encode_native_boundary_peer_proof(
    const NativeTerminalBinding& binding,
    const NativeBoundaryChallenge& challenge,
    std::span<const std::uint8_t> transcript,
    std::vector<std::uint8_t>& output)
{
    if (transcript.empty() ||
        transcript.size() > 65536 ||
        std::all_of(
            challenge.begin(),
            challenge.end(),
            [](std::uint8_t value) {
                return value == 0;
            })) {
        return false;
    }

    std::vector<std::uint8_t> terminal{};

    if (!encode_native_terminal_binding(
            binding, terminal)) {
        return false;
    }

    constexpr std::string_view domain{
        "AegisRoute/NativeBoundaryPeerProof/v1"
    };

    std::vector<std::uint8_t> bytes(
        domain.begin(), domain.end());

    bytes.push_back(0);

    const auto append =
        [&](std::span<const std::uint8_t> value) {
            const auto length =
                static_cast<std::uint32_t>(value.size());

            for (int shift = 24; shift >= 0; shift -= 8) {
                bytes.push_back(
                    static_cast<std::uint8_t>(
                        length >> shift));
            }

            bytes.insert(
                bytes.end(),
                value.begin(),
                value.end());
        };

    append(terminal);
    append(challenge);
    append(transcript);

    output = std::move(bytes);
    return true;
}

[[nodiscard]] inline bool sign_native_boundary_peer_proof(
    const NativeTerminalBinding& binding,
    const NativeBoundaryChallenge& challenge,
    std::span<const std::uint8_t> transcript,
    const crypto::Ed25519PrivateKey& ed25519,
    const crypto::MlDsa65PrivateKey& ml_dsa,
    crypto::HybridSignature& output)
{
    std::vector<std::uint8_t> bytes{};

    if (!encode_native_boundary_peer_proof(
            binding, challenge, transcript, bytes)) {
        return false;
    }

    crypto::HybridSignature candidate{};

    if (!crypto::hybrid_sign(
            ed25519, ml_dsa, bytes, candidate)) {
        return false;
    }

    output = std::move(candidate);
    return true;
}

// Boundary keys must come from independently authenticated
// Trust credentials, never from the received proof.
//
// The caller must generate a fresh unpredictable challenge,
// retain it in pending handshake state, and consume it once.

[[nodiscard]] inline bool verify_native_boundary_peer_proof(
    const SignedNativeTerminalAuthorization& authorization,
    const NativeTerminalTrustContext& trusted,
    std::uint64_t expected_circuit_id,
    ExtensionGrantDirection expected_direction,
    const crypto::HybridPublicKeys& trusted_boundary_keys,
    const NativeBoundaryChallenge& expected_challenge,
    std::span<const std::uint8_t> expected_transcript,
    const crypto::HybridSignature& signature,
    std::uint64_t now)
{
    if (!verify_native_terminal_authorization(
            authorization,
            trusted,
            expected_circuit_id,
            expected_direction,
            now)) {
        return false;
    }

    std::vector<std::uint8_t> bytes{};

    return encode_native_boundary_peer_proof(
               authorization.binding,
               expected_challenge,
               expected_transcript,
               bytes) &&
           crypto::hybrid_verify(
               trusted_boundary_keys,
               bytes,
               signature);
}

} // namespace aegis::control
