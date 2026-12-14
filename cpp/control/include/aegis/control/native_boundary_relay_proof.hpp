#pragma once

#include <aegis/control/native_boundary_peer_proof.hpp>

namespace aegis::control {

[[nodiscard]] inline bool encode_native_boundary_relay_proof(
    const NativeTerminalBinding& binding,
    const NativeBoundaryChallenge& challenge,
    std::span<const std::uint8_t> transcript,
    std::vector<std::uint8_t>& output)
{
    std::vector<std::uint8_t> canonical{};

    if (!encode_native_boundary_peer_proof(
            binding, challenge, transcript, canonical)) {
        return false;
    }

    constexpr std::string_view domain{
        "AegisRoute/NativeBoundaryRelayProof/v1"
    };

    std::vector<std::uint8_t> bytes(
        domain.begin(), domain.end());

    bytes.push_back(0);

    bytes.insert(
        bytes.end(),
        canonical.begin(),
        canonical.end());

    output = std::move(bytes);
    return true;
}

[[nodiscard]] inline bool sign_native_boundary_relay_proof(
    const NativeTerminalBinding& binding,
    const NativeBoundaryChallenge& challenge,
    std::span<const std::uint8_t> transcript,
    const crypto::Ed25519PrivateKey& ed25519,
    const crypto::MlDsa65PrivateKey& ml_dsa,
    crypto::HybridSignature& output)
{
    std::vector<std::uint8_t> bytes{};

    return encode_native_boundary_relay_proof(
               binding, challenge, transcript, bytes) &&
           crypto::hybrid_sign(
               ed25519, ml_dsa, bytes, output);
}

// trusted_relay_keys must be independently resolved
// from authenticated Trust credentials.
//
// The challenge must originate at the receiving boundary
// and be consumed exactly once by its handshake state.

[[nodiscard]] inline bool verify_native_boundary_relay_proof(
    const SignedNativeTerminalAuthorization& authorization,
    const NativeTerminalTrustContext& trusted,
    std::uint64_t expected_circuit_id,
    ExtensionGrantDirection expected_direction,
    const crypto::HybridPublicKeys& trusted_relay_keys,
    const NativeBoundaryChallenge& challenge,
    std::span<const std::uint8_t> transcript,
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

    // Issuer keys must not double as relay identities.
    const auto& allocation =
        trusted.relay.allocation_issuer_keys;

    const auto& grant =
        trusted.relay.grant_issuer_keys;

    if (trusted_relay_keys.ed25519 == allocation.ed25519 ||
        trusted_relay_keys.ml_dsa_65 == allocation.ml_dsa_65 ||
        trusted_relay_keys.ed25519 == grant.ed25519 ||
        trusted_relay_keys.ml_dsa_65 == grant.ml_dsa_65) {
        return false;
    }

    std::vector<std::uint8_t> bytes{};

    return encode_native_boundary_relay_proof(
               authorization.binding,
               challenge,
               transcript,
               bytes) &&
           crypto::hybrid_verify(
               trusted_relay_keys,
               bytes,
               signature);
}

} // namespace aegis::control
