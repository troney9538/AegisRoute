#pragma once

#include <aegis/crypto/secure_buffer.hpp>

#include <array>
#include <cstddef>
#include <cstdint>

namespace aegis::crypto {

inline constexpr std::size_t x25519_key_size{32};
inline constexpr std::size_t x25519_shared_secret_size{32};

using X25519PrivateKey =
    SecureBuffer<x25519_key_size>;

using X25519PublicKey =
    std::array<std::uint8_t, x25519_key_size>;

using X25519SharedSecret =
    SecureBuffer<x25519_shared_secret_size>;

struct X25519KeyPair
{
    X25519PrivateKey private_key{};
    X25519PublicKey public_key{};
};

[[nodiscard]]
bool x25519_generate_key_pair(
    X25519KeyPair& key_pair
);

[[nodiscard]]
bool x25519_derive_shared_secret(
    const X25519PrivateKey& local_private_key,
    const X25519PublicKey& peer_public_key,
    X25519SharedSecret& shared_secret
);

} // namespace aegis::crypto
