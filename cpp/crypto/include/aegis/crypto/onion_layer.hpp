#pragma once

#include <aegis/crypto/chacha20_poly1305.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace aegis::crypto {

struct OnionLayer
{
    ChaCha20Poly1305Nonce nonce{};
    ChaCha20Poly1305Tag tag{};
    std::vector<std::uint8_t> ciphertext{};
};

[[nodiscard]]
bool onion_layer_encrypt(
    const ChaCha20Poly1305Key& key,
    const ChaCha20Poly1305Nonce& nonce,
    std::span<const std::uint8_t> plaintext,
    std::span<const std::uint8_t> aad,
    OnionLayer& layer
);

[[nodiscard]]
bool onion_layer_decrypt(
    const ChaCha20Poly1305Key& key,
    const OnionLayer& layer,
    std::span<const std::uint8_t> aad,
    std::vector<std::uint8_t>& plaintext
);

inline constexpr std::size_t onion_layer_header_size{
    chacha20_poly1305_nonce_size +
    chacha20_poly1305_tag_size +
    sizeof(std::uint32_t)
};

using SerializedOnionLayer =
    std::vector<std::uint8_t>;

[[nodiscard]]
bool serialize_onion_layer(
    const OnionLayer& layer,
    SerializedOnionLayer& output
);

[[nodiscard]]
bool deserialize_onion_layer(
    std::span<const std::uint8_t> bytes,
    OnionLayer& layer
);

} // namespace aegis::crypto
