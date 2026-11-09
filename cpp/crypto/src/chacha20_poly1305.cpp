#include <aegis/crypto/chacha20_poly1305.hpp>

#include <openssl/evp.h>

#include <climits>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

namespace aegis::crypto {
namespace {

struct EvpCipherContextDeleter
{
    void operator()(EVP_CIPHER_CTX* context) const noexcept
    {
        EVP_CIPHER_CTX_free(context);
    }
};

using EvpCipherContext =
    std::unique_ptr<EVP_CIPHER_CTX, EvpCipherContextDeleter>;

[[nodiscard]]
bool size_fits_openssl_int(std::size_t size) noexcept
{
    return size <= static_cast<std::size_t>(INT_MAX);
}

} // namespace

bool chacha20_poly1305_encrypt(
    const ChaCha20Poly1305Key& key,
    const ChaCha20Poly1305Nonce& nonce,
    std::span<const std::uint8_t> plaintext,
    std::span<const std::uint8_t> aad,
    ChaCha20Poly1305Ciphertext& output
)
{
    if (!size_fits_openssl_int(plaintext.size()) ||
        !size_fits_openssl_int(aad.size())) {
        return false;
    }

    EvpCipherContext context{EVP_CIPHER_CTX_new()};
    if (!context) {
        return false;
    }

    if (EVP_EncryptInit_ex(
            context.get(),
            EVP_chacha20_poly1305(),
            nullptr,
            nullptr,
            nullptr
        ) != 1) {
        return false;
    }

    if (EVP_CIPHER_CTX_ctrl(
            context.get(),
            EVP_CTRL_AEAD_SET_IVLEN,
            static_cast<int>(nonce.size()),
            nullptr
        ) != 1) {
        return false;
    }

    if (EVP_EncryptInit_ex(
            context.get(),
            nullptr,
            nullptr,
            key.data(),
            nonce.data()
        ) != 1) {
        return false;
    }

    int length{0};

    if (!aad.empty()) {
        if (EVP_EncryptUpdate(
                context.get(),
                nullptr,
                &length,
                aad.data(),
                static_cast<int>(aad.size())
            ) != 1) {
            return false;
        }
    }

    std::vector<std::uint8_t> ciphertext(plaintext.size());

    int ciphertext_length{0};

    if (!plaintext.empty()) {
        if (EVP_EncryptUpdate(
                context.get(),
                ciphertext.data(),
                &length,
                plaintext.data(),
                static_cast<int>(plaintext.size())
            ) != 1) {
            return false;
        }

        ciphertext_length = length;
    }

    if (EVP_EncryptFinal_ex(
            context.get(),
            ciphertext.data() + ciphertext_length,
            &length
        ) != 1) {
        return false;
    }

    ciphertext_length += length;
    ciphertext.resize(static_cast<std::size_t>(ciphertext_length));

    ChaCha20Poly1305Tag tag{};

    if (EVP_CIPHER_CTX_ctrl(
            context.get(),
            EVP_CTRL_AEAD_GET_TAG,
            static_cast<int>(tag.size()),
            tag.data()
        ) != 1) {
        return false;
    }

    ChaCha20Poly1305Ciphertext result{};
    result.ciphertext = std::move(ciphertext);
    result.tag = tag;

    output = std::move(result);
    return true;
}

bool chacha20_poly1305_decrypt(
    const ChaCha20Poly1305Key& key,
    const ChaCha20Poly1305Nonce& nonce,
    std::span<const std::uint8_t> ciphertext,
    std::span<const std::uint8_t> aad,
    const ChaCha20Poly1305Tag& tag,
    std::vector<std::uint8_t>& plaintext
)
{
    if (!size_fits_openssl_int(ciphertext.size()) ||
        !size_fits_openssl_int(aad.size())) {
        return false;
    }

    EvpCipherContext context{EVP_CIPHER_CTX_new()};
    if (!context) {
        return false;
    }

    if (EVP_DecryptInit_ex(
            context.get(),
            EVP_chacha20_poly1305(),
            nullptr,
            nullptr,
            nullptr
        ) != 1) {
        return false;
    }

    if (EVP_CIPHER_CTX_ctrl(
            context.get(),
            EVP_CTRL_AEAD_SET_IVLEN,
            static_cast<int>(nonce.size()),
            nullptr
        ) != 1) {
        return false;
    }

    if (EVP_DecryptInit_ex(
            context.get(),
            nullptr,
            nullptr,
            key.data(),
            nonce.data()
        ) != 1) {
        return false;
    }

    int length{0};

    if (!aad.empty()) {
        if (EVP_DecryptUpdate(
                context.get(),
                nullptr,
                &length,
                aad.data(),
                static_cast<int>(aad.size())
            ) != 1) {
            return false;
        }
    }

    std::vector<std::uint8_t> candidate_plaintext(ciphertext.size());

    int plaintext_length{0};

    if (!ciphertext.empty()) {
        if (EVP_DecryptUpdate(
                context.get(),
                candidate_plaintext.data(),
                &length,
                ciphertext.data(),
                static_cast<int>(ciphertext.size())
            ) != 1) {
            return false;
        }

        plaintext_length = length;
    }

    ChaCha20Poly1305Tag tag_copy{tag};

    if (EVP_CIPHER_CTX_ctrl(
            context.get(),
            EVP_CTRL_AEAD_SET_TAG,
            static_cast<int>(tag_copy.size()),
            tag_copy.data()
        ) != 1) {
        return false;
    }

    const int final_result =
        EVP_DecryptFinal_ex(
            context.get(),
            candidate_plaintext.data() + plaintext_length,
            &length
        );

    if (final_result != 1) {
        return false;
    }

    plaintext_length += length;
    candidate_plaintext.resize(
        static_cast<std::size_t>(plaintext_length)
    );

    plaintext = std::move(candidate_plaintext);
    return true;
}

} // namespace aegis::crypto
