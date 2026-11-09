#include <aegis/crypto/onion_layer.hpp>

#include <algorithm>
#include <limits>
#include <utility>
#include <vector>

namespace aegis::crypto {

bool onion_layer_encrypt(
    const ChaCha20Poly1305Key& key,
    const ChaCha20Poly1305Nonce& nonce,
    std::span<const std::uint8_t> plaintext,
    std::span<const std::uint8_t> aad,
    OnionLayer& layer
)
{
    ChaCha20Poly1305Ciphertext encrypted{};

    if (!chacha20_poly1305_encrypt(
            key,
            nonce,
            plaintext,
            aad,
            encrypted
        )) {
        return false;
    }

    OnionLayer candidate{};
    candidate.nonce = nonce;
    candidate.tag = encrypted.tag;
    candidate.ciphertext =
        std::move(encrypted.ciphertext);

    layer = std::move(candidate);
    return true;
}

bool onion_layer_decrypt(
    const ChaCha20Poly1305Key& key,
    const OnionLayer& layer,
    std::span<const std::uint8_t> aad,
    std::vector<std::uint8_t>& plaintext
)
{
    std::vector<std::uint8_t> candidate{};

    if (!chacha20_poly1305_decrypt(
            key,
            layer.nonce,
            layer.ciphertext,
            aad,
            layer.tag,
            candidate
        )) {
        return false;
    }

    plaintext = std::move(candidate);
    return true;
}


bool serialize_onion_layer(
    const OnionLayer& layer,
    SerializedOnionLayer& output
)
{
    if (layer.ciphertext.size() >
        static_cast<std::size_t>(
            std::numeric_limits<std::uint32_t>::max()
        )) {
        return false;
    }

    const auto ciphertext_length =
        static_cast<std::uint32_t>(
            layer.ciphertext.size()
        );

    SerializedOnionLayer candidate;
    candidate.reserve(
        onion_layer_header_size +
        layer.ciphertext.size()
    );

    candidate.insert(
        candidate.end(),
        layer.nonce.begin(),
        layer.nonce.end()
    );

    candidate.insert(
        candidate.end(),
        layer.tag.begin(),
        layer.tag.end()
    );

    candidate.push_back(
        static_cast<std::uint8_t>(
            (ciphertext_length >> 24U) & 0xffU
        )
    );

    candidate.push_back(
        static_cast<std::uint8_t>(
            (ciphertext_length >> 16U) & 0xffU
        )
    );

    candidate.push_back(
        static_cast<std::uint8_t>(
            (ciphertext_length >> 8U) & 0xffU
        )
    );

    candidate.push_back(
        static_cast<std::uint8_t>(
            ciphertext_length & 0xffU
        )
    );

    candidate.insert(
        candidate.end(),
        layer.ciphertext.begin(),
        layer.ciphertext.end()
    );

    output = std::move(candidate);
    return true;
}

bool deserialize_onion_layer(
    std::span<const std::uint8_t> bytes,
    OnionLayer& layer
)
{
    if (bytes.size() < onion_layer_header_size) {
        return false;
    }

    constexpr std::size_t nonce_offset{0};

    constexpr std::size_t tag_offset{
        chacha20_poly1305_nonce_size
    };

    constexpr std::size_t length_offset{
        chacha20_poly1305_nonce_size +
        chacha20_poly1305_tag_size
    };

    const std::uint32_t ciphertext_length =
        (static_cast<std::uint32_t>(
            bytes[length_offset]
        ) << 24U) |
        (static_cast<std::uint32_t>(
            bytes[length_offset + 1U]
        ) << 16U) |
        (static_cast<std::uint32_t>(
            bytes[length_offset + 2U]
        ) << 8U) |
        static_cast<std::uint32_t>(
            bytes[length_offset + 3U]
        );

    const auto expected_size =
        onion_layer_header_size +
        static_cast<std::size_t>(
            ciphertext_length
        );

    if (bytes.size() != expected_size) {
        return false;
    }

    OnionLayer candidate{};

    std::copy_n(
        bytes.begin() + nonce_offset,
        chacha20_poly1305_nonce_size,
        candidate.nonce.begin()
    );

    std::copy_n(
        bytes.begin() + tag_offset,
        chacha20_poly1305_tag_size,
        candidate.tag.begin()
    );

    candidate.ciphertext.assign(
        bytes.begin() + onion_layer_header_size,
        bytes.end()
    );

    layer = std::move(candidate);
    return true;
}

} // namespace aegis::crypto
