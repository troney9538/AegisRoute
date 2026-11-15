#pragma once

#include <aegis/crypto/secure_buffer.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace aegis::crypto {

// FIPS 204 ML-DSA-65.
// Raw expanded private-key representation used by OpenSSL 4.0.

inline constexpr std::size_t ml_dsa_65_private_key_size{4032};
inline constexpr std::size_t ml_dsa_65_public_key_size{1952};
inline constexpr std::size_t ml_dsa_65_signature_size{3309};

using MlDsa65PrivateKey =
    SecureBuffer<ml_dsa_65_private_key_size>;

using MlDsa65PublicKey =
    std::array<std::uint8_t, ml_dsa_65_public_key_size>;

using MlDsa65Signature =
    std::array<std::uint8_t, ml_dsa_65_signature_size>;

struct MlDsa65KeyPair
{
    MlDsa65PrivateKey private_key{};
    MlDsa65PublicKey public_key{};
};

// Generate a new ML-DSA-65 key pair.
// The private key must never be logged or transmitted.

[[nodiscard]]
bool ml_dsa_65_generate_key_pair(
    MlDsa65KeyPair& key_pair
);

// Sign the exact supplied message bytes.
// Authentication context and transcript construction
// are responsibilities of the calling protocol layer.

[[nodiscard]]
bool ml_dsa_65_sign(
    const MlDsa65PrivateKey& private_key,
    std::span<const std::uint8_t> message,
    MlDsa65Signature& signature
);

// Verify an ML-DSA-65 signature.
// Returns false when verification fails.
// Trusted public-key identity validation must be
// performed separately by the calling protocol layer.

[[nodiscard]]
bool ml_dsa_65_verify(
    const MlDsa65PublicKey& public_key,
    std::span<const std::uint8_t> message,
    const MlDsa65Signature& signature
);

} // namespace aegis::crypto
