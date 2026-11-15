#pragma once

#include <aegis/crypto/ed25519.hpp>
#include <aegis/crypto/ml_dsa_65.hpp>

#include <cstdint>
#include <span>

namespace aegis::crypto {

// Both signature algorithms are mandatory.
// No single-algorithm fallback is permitted.

struct HybridSignature
{
    Ed25519Signature ed25519{};
    MlDsa65Signature ml_dsa_65{};
};

struct HybridPublicKeys
{
    Ed25519PublicKey ed25519{};
    MlDsa65PublicKey ml_dsa_65{};
};

// Sign the same exact message bytes using both algorithms.
//
// The caller must construct an appropriately domain-separated,
// transcript-bound authentication message.
//
// On failure, the output signature must remain unchanged.

[[nodiscard]]
bool hybrid_sign(
    const Ed25519PrivateKey& ed25519_private_key,
    const MlDsa65PrivateKey& ml_dsa_65_private_key,
    std::span<const std::uint8_t> message,
    HybridSignature& signature
);

// Both signatures must verify successfully.
//
// Public keys must already be associated with the same
// trusted relay identity by the calling protocol layer.
//
// A successful result does not independently establish
// relay identity or handshake completion.

[[nodiscard]]
bool hybrid_verify(
    const HybridPublicKeys& public_keys,
    std::span<const std::uint8_t> message,
    const HybridSignature& signature
);

} // namespace aegis::crypto
