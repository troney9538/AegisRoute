#pragma once

#include <aegis/crypto/hkdf_sha256.hpp>
#include <aegis/crypto/ml_kem_768.hpp>
#include <aegis/crypto/x25519.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>

namespace aegis::crypto {

inline constexpr std::size_t
    hybrid_transcript_hash_size{32};

using HybridTranscriptHash =
    std::array<
        std::uint8_t,
        hybrid_transcript_hash_size
    >;

struct HybridTrafficKeys
{
    HkdfSha256Key forward_key{};
    HkdfSha256Key reverse_key{};
};

// Derives direction-separated keys from both mandatory
// shared secrets and an authenticated handshake transcript.
//
// The caller must verify relay identity and construct the
// canonical transcript hash before using these keys.
//
// This function does not perform relay authentication,
// key confirmation, or circuit establishment.
[[nodiscard]]
bool derive_hybrid_traffic_keys(
    const X25519SharedSecret& x25519_secret,
    const MlKem768SharedSecret& ml_kem_secret,
    const HybridTranscriptHash& transcript_hash,
    std::uint64_t circuit_id,
    std::string_view relay_id,
    HybridTrafficKeys& traffic_keys
);

// Version 2 hybrid traffic-key derivation.
//
// Requires both X25519 and ML-KEM-768 shared secrets.
// The transcript hash must come from the authenticated
// Version 2 handshake transcript.
//
// This function does not authenticate relay identity,
// confirm key possession, or establish a circuit.
//
// Version 2 key derivation is implemented and regression-tested.
// Runtime use requires authenticated relay identity, a validated
// Version 2 transcript, and successful key confirmation.
[[nodiscard]]
bool derive_hybrid_traffic_keys_v2(
    const X25519SharedSecret& x25519_secret,
    const MlKem768SharedSecret& ml_kem_secret,
    const HybridTranscriptHash& transcript_hash,
    std::uint64_t circuit_id,
    std::string_view relay_id,
    HybridTrafficKeys& traffic_keys
);

} // namespace aegis::crypto
