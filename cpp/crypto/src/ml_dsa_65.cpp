#include <aegis/crypto/ml_dsa_65.hpp>

#include <openssl/evp.h>

#include <cstddef>
#include <memory>
#include <utility>

namespace aegis::crypto {
namespace {

struct PkeyDeleter
{
    void operator()(EVP_PKEY* key) const noexcept
    {
        EVP_PKEY_free(key);
    }
};

struct PkeyContextDeleter
{
    void operator()(EVP_PKEY_CTX* context) const noexcept
    {
        EVP_PKEY_CTX_free(context);
    }
};

using Pkey = std::unique_ptr<EVP_PKEY, PkeyDeleter>;
using PkeyContext =
    std::unique_ptr<EVP_PKEY_CTX, PkeyContextDeleter>;

} // namespace

bool ml_dsa_65_generate_key_pair(
    MlDsa65KeyPair& key_pair
)
{
    PkeyContext context{
        EVP_PKEY_CTX_new_from_name(
            nullptr,
            "ML-DSA-65",
            nullptr
        )
    };

    if (!context ||
        EVP_PKEY_keygen_init(context.get()) != 1) {
        return false;
    }

    EVP_PKEY* raw_key{nullptr};

    if (EVP_PKEY_generate(
            context.get(),
            &raw_key) != 1) {
        EVP_PKEY_free(raw_key);
        return false;
    }

    Pkey key{raw_key};

    if (!key) {
        return false;
    }

    MlDsa65KeyPair candidate{};

    std::size_t private_size =
        candidate.private_key.size();

    std::size_t public_size =
        candidate.public_key.size();

    if (EVP_PKEY_get_raw_private_key(
            key.get(),
            candidate.private_key.data(),
            &private_size) != 1 ||
        private_size != candidate.private_key.size()) {
        return false;
    }

    if (EVP_PKEY_get_raw_public_key(
            key.get(),
            candidate.public_key.data(),
            &public_size) != 1 ||
        public_size != candidate.public_key.size()) {
        return false;
    }

    key_pair = std::move(candidate);
    return true;
}


bool ml_dsa_65_sign(
    const MlDsa65PrivateKey& private_key,
    std::span<const std::uint8_t> message,
    MlDsa65Signature& signature
)
{
    Pkey key{
        EVP_PKEY_new_raw_private_key_ex(
            nullptr,
            "ML-DSA-65",
            nullptr,
            private_key.data(),
            private_key.size()
        )
    };

    if (!key) {
        return false;
    }

    using MdContext = std::unique_ptr<
        EVP_MD_CTX,
        decltype(&EVP_MD_CTX_free)
    >;

    MdContext context{
        EVP_MD_CTX_new(),
        EVP_MD_CTX_free
    };

    if (!context ||
        EVP_DigestSignInit_ex(
            context.get(),
            nullptr,
            nullptr,
            nullptr,
            nullptr,
            key.get(),
            nullptr
        ) != 1) {
        return false;
    }

    MlDsa65Signature candidate{};
    std::size_t signature_size = candidate.size();

    if (EVP_DigestSign(
            context.get(),
            candidate.data(),
            &signature_size,
            message.data(),
            message.size()
        ) != 1 ||
        signature_size != candidate.size()) {
        return false;
    }

    signature = candidate;
    return true;
}


bool ml_dsa_65_verify(
    const MlDsa65PublicKey& public_key,
    std::span<const std::uint8_t> message,
    const MlDsa65Signature& signature
)
{
    Pkey key{
        EVP_PKEY_new_raw_public_key_ex(
            nullptr,
            "ML-DSA-65",
            nullptr,
            public_key.data(),
            public_key.size()
        )
    };

    if (!key) {
        return false;
    }

    using MdContext = std::unique_ptr<
        EVP_MD_CTX,
        decltype(&EVP_MD_CTX_free)
    >;

    MdContext context{
        EVP_MD_CTX_new(),
        EVP_MD_CTX_free
    };

    if (!context ||
        EVP_DigestVerifyInit_ex(
            context.get(),
            nullptr,
            nullptr,
            nullptr,
            nullptr,
            key.get(),
            nullptr
        ) != 1) {
        return false;
    }

    return EVP_DigestVerify(
        context.get(),
        signature.data(),
        signature.size(),
        message.data(),
        message.size()
    ) == 1;
}

} // namespace aegis::crypto
