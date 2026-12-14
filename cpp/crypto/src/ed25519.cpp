#include <aegis/crypto/ed25519.hpp>

#include <openssl/evp.h>

#include <cstddef>
#include <cstdint>
#include <memory>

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

struct MdContextDeleter
{
    void operator()(EVP_MD_CTX* context) const noexcept
    {
        EVP_MD_CTX_free(context);
    }
};

using Pkey = std::unique_ptr<EVP_PKEY, PkeyDeleter>;
using PkeyContext =
    std::unique_ptr<EVP_PKEY_CTX, PkeyContextDeleter>;
using MdContext =
    std::unique_ptr<EVP_MD_CTX, MdContextDeleter>;

} // namespace

bool ed25519_generate_key_pair(
    Ed25519KeyPair& key_pair
)
{
    PkeyContext context{
        EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr)
    };

    if (!context ||
        EVP_PKEY_keygen_init(context.get()) != 1) {
        return false;
    }

    EVP_PKEY* raw_key{nullptr};

    if (EVP_PKEY_keygen(context.get(), &raw_key) != 1) {
        return false;
    }

    Pkey key{raw_key};
    Ed25519KeyPair candidate{};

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

    key_pair = candidate;
    return true;
}

bool ed25519_sign(
    const Ed25519PrivateKey& private_key,
    std::span<const std::uint8_t> message,
    Ed25519Signature& signature
)
{
    Pkey key{
        EVP_PKEY_new_raw_private_key(
            EVP_PKEY_ED25519,
            nullptr,
            private_key.data(),
            private_key.size()
        )
    };

    if (!key) {
        return false;
    }

    MdContext context{EVP_MD_CTX_new()};

    if (!context ||
        EVP_DigestSignInit(
            context.get(),
            nullptr,
            nullptr,
            nullptr,
            key.get()) != 1) {
        return false;
    }

    Ed25519Signature candidate{};
    std::size_t signature_size = candidate.size();

    if (EVP_DigestSign(
            context.get(),
            candidate.data(),
            &signature_size,
            message.data(),
            message.size()) != 1 ||
        signature_size != candidate.size()) {
        return false;
    }

    signature = candidate;
    return true;
}

bool ed25519_verify(
    const Ed25519PublicKey& public_key,
    std::span<const std::uint8_t> message,
    const Ed25519Signature& signature
)
{
    Pkey key{
        EVP_PKEY_new_raw_public_key(
            EVP_PKEY_ED25519,
            nullptr,
            public_key.data(),
            public_key.size()
        )
    };

    if (!key) {
        return false;
    }

    MdContext context{EVP_MD_CTX_new()};

    if (!context ||
        EVP_DigestVerifyInit(
            context.get(),
            nullptr,
            nullptr,
            nullptr,
            key.get()) != 1) {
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
