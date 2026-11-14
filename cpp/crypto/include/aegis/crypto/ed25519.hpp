#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace aegis::crypto {

inline constexpr std::size_t ed25519_private_key_size{32};
inline constexpr std::size_t ed25519_public_key_size{32};
inline constexpr std::size_t ed25519_signature_size{64};

using Ed25519PrivateKey =
    std::array<std::uint8_t, ed25519_private_key_size>;

using Ed25519PublicKey =
    std::array<std::uint8_t, ed25519_public_key_size>;

using Ed25519Signature =
    std::array<std::uint8_t, ed25519_signature_size>;

struct Ed25519KeyPair
{
    Ed25519PrivateKey private_key{};
    Ed25519PublicKey public_key{};
};

[[nodiscard]]
bool ed25519_generate_key_pair(
    Ed25519KeyPair& key_pair
);

[[nodiscard]]
bool ed25519_sign(
    const Ed25519PrivateKey& private_key,
    std::span<const std::uint8_t> message,
    Ed25519Signature& signature
);

[[nodiscard]]
bool ed25519_verify(
    const Ed25519PublicKey& public_key,
    std::span<const std::uint8_t> message,
    const Ed25519Signature& signature
);

} // namespace aegis::crypto
