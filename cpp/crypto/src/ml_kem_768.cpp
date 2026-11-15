#include <aegis/crypto/ml_kem_768.hpp>
#include <aegis/crypto/secure_buffer.hpp>

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include <algorithm>
#include <cstddef>
#include <memory>

namespace aegis::crypto {
namespace {

struct EvpPkeyDeleter
{
    void operator()(EVP_PKEY* key) const noexcept
    {
        EVP_PKEY_free(key);
    }
};

struct EvpPkeyContextDeleter
{
    void operator()(EVP_PKEY_CTX* context) const noexcept
    {
        EVP_PKEY_CTX_free(context);
    }
};

using EvpPkey =
    std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;

using EvpPkeyContext =
    std::unique_ptr<EVP_PKEY_CTX, EvpPkeyContextDeleter>;

using SecretBuffer =
    SecureBuffer<ml_kem_768_shared_secret_size>;

using PrivateKeyBuffer =
    SecureBuffer<ml_kem_768_private_key_size>;

} // namespace

bool ml_kem_768_generate_key_pair(
    MlKem768KeyPair& key_pair)
{
    EvpPkeyContext context{
        EVP_PKEY_CTX_new_from_name(
            nullptr,
            "ML-KEM-768",
            nullptr)
    };

    if (!context ||
        EVP_PKEY_keygen_init(context.get()) != 1) {
        return false;
    }

    EVP_PKEY* raw_key{nullptr};

    if (EVP_PKEY_keygen(
            context.get(),
            &raw_key) != 1) {
        return false;
    }

    EvpPkey generated{raw_key};

    PrivateKeyBuffer private_candidate{};
    MlKem768PublicKey public_candidate{};

    std::size_t private_length{
        private_candidate.size()
    };

    std::size_t public_length{
        public_candidate.size()
    };

    if (EVP_PKEY_get_raw_private_key(
            generated.get(),
            private_candidate.data(),
            &private_length) != 1 ||
        private_length != private_candidate.size()) {
        return false;
    }

    if (EVP_PKEY_get_raw_public_key(
            generated.get(),
            public_candidate.data(),
            &public_length) != 1 ||
        public_length != public_candidate.size()) {
        return false;
    }

    key_pair.private_key = std::move(private_candidate);
    key_pair.public_key = public_candidate;

    return true;
}

bool ml_kem_768_encapsulate(
    const MlKem768PublicKey& public_key,
    MlKem768Ciphertext& ciphertext,
    MlKem768SharedSecret& shared_secret)
{
    EvpPkey recipient{
        EVP_PKEY_new_raw_public_key_ex(
            nullptr,
            "ML-KEM-768",
            nullptr,
            public_key.data(),
            public_key.size())
    };

    if (!recipient) {
        return false;
    }

    EvpPkeyContext context{
        EVP_PKEY_CTX_new_from_pkey(
            nullptr,
            recipient.get(),
            nullptr)
    };

    if (!context ||
        EVP_PKEY_encapsulate_init(
            context.get(),
            nullptr) != 1) {
        return false;
    }

    MlKem768Ciphertext ciphertext_candidate{};
    SecretBuffer secret_candidate{};

    std::size_t ciphertext_length{
        ciphertext_candidate.size()
    };

    std::size_t secret_length{
        secret_candidate.size()
    };

    if (EVP_PKEY_encapsulate(
            context.get(),
            ciphertext_candidate.data(),
            &ciphertext_length,
            secret_candidate.data(),
            &secret_length) != 1 ||
        ciphertext_length != ciphertext_candidate.size() ||
        secret_length != secret_candidate.size()) {
        return false;
    }

    ciphertext = ciphertext_candidate;
    shared_secret = std::move(secret_candidate);

    return true;
}

bool ml_kem_768_decapsulate(
    const MlKem768PrivateKey& private_key,
    const MlKem768Ciphertext& ciphertext,
    MlKem768SharedSecret& shared_secret)
{
    EvpPkey recipient{
        EVP_PKEY_new_raw_private_key_ex(
            nullptr,
            "ML-KEM-768",
            nullptr,
            private_key.data(),
            private_key.size())
    };

    if (!recipient) {
        return false;
    }

    EvpPkeyContext context{
        EVP_PKEY_CTX_new_from_pkey(
            nullptr,
            recipient.get(),
            nullptr)
    };

    if (!context ||
        EVP_PKEY_decapsulate_init(
            context.get(),
            nullptr) != 1) {
        return false;
    }

    SecretBuffer secret_candidate{};

    std::size_t secret_length{
        secret_candidate.size()
    };

    if (EVP_PKEY_decapsulate(
            context.get(),
            secret_candidate.data(),
            &secret_length,
            ciphertext.data(),
            ciphertext.size()) != 1 ||
        secret_length != secret_candidate.size()) {
        return false;
    }

    shared_secret = std::move(secret_candidate);

    return true;
}

} // namespace aegis::crypto
