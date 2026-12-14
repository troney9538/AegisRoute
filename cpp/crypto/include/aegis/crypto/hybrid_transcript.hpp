#pragma once

#include <aegis/crypto/hybrid_key_schedule.hpp>
#include <aegis/crypto/ml_kem_768.hpp>
#include <aegis/crypto/x25519.hpp>

#include <cstdint>
#include <string_view>

namespace aegis::crypto {

// This is a new hybrid-handshake transcript format.
// It is not the legacy X25519-only circuit handshake.
//
// All fields must be encoded canonically and authenticated.
// Relay identity trust is established separately.
//
// The protocol version is explicit and must be validated.
// Circuit IDs must be nonzero.
// Relay IDs must be valid and nonempty.
//
// The ML-KEM public key and ciphertext are mandatory.
// No classical-only fallback is permitted.

struct HybridHandshakeTranscript
{
    std::uint8_t protocol_version{1};

    std::uint64_t circuit_id{0};

    std::string_view relay_id{};

    X25519PublicKey client_x25519_public_key{};

    X25519PublicKey relay_x25519_public_key{};

    MlKem768PublicKey ml_kem_public_key{};

    MlKem768Ciphertext ml_kem_ciphertext{};
};

// Computes a SHA-256 digest over a canonical,
// domain-separated encoding of the handshake fields.
//
// This function does not verify relay identity,
// signatures, key confirmation, or key possession.
//
// On failure, transcript_hash must remain unchanged.

[[nodiscard]]
bool compute_hybrid_transcript_hash(
    const HybridHandshakeTranscript& transcript,
    HybridTranscriptHash& transcript_hash
);

// Version 2 transcript hashing interface.
//
// This is a separate protocol operation from the
// historical Version 1 transcript hash.
//
// Version 2 canonical hashing is implemented and regression-tested.
// This function alone does not authenticate or complete a handshake.
// Runtime integration requires relay authentication and key confirmation.
[[nodiscard]]
bool compute_hybrid_transcript_hash_v2(
    const HybridHandshakeTranscript& transcript,
    HybridTranscriptHash& transcript_hash
);

} // namespace aegis::crypto
