#pragma once

#include <aegis/crypto/secure_buffer.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace aegis::crypto {

inline constexpr std::size_t chacha20_poly1305_key_size{32};
inline constexpr std::size_t chacha20_poly1305_nonce_size{12};
inline constexpr std::size_t chacha20_poly1305_tag_size{16};

using ChaCha20Poly1305Key =
    SecureBuffer<chacha20_poly1305_key_size>;

using ChaCha20Poly1305Nonce =
    std::array<std::uint8_t, chacha20_poly1305_nonce_size>;

using ChaCha20Poly1305Tag =
    std::array<std::uint8_t, chacha20_poly1305_tag_size>;

struct ChaCha20Poly1305Ciphertext
{
    std::vector<std::uint8_t> ciphertext{};
    ChaCha20Poly1305Tag tag{};
};

[[nodiscard]]
bool chacha20_poly1305_encrypt(
    const ChaCha20Poly1305Key& key,
    const ChaCha20Poly1305Nonce& nonce,
    std::span<const std::uint8_t> plaintext,
    std::span<const std::uint8_t> aad,
    ChaCha20Poly1305Ciphertext& output
);

[[nodiscard]]
bool chacha20_poly1305_decrypt(
    const ChaCha20Poly1305Key& key,
    const ChaCha20Poly1305Nonce& nonce,
    std::span<const std::uint8_t> ciphertext,
    std::span<const std::uint8_t> aad,
    const ChaCha20Poly1305Tag& tag,
    std::vector<std::uint8_t>& plaintext
);

} // namespace aegis::crypto
