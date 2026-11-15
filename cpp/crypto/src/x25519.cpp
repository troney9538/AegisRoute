#include <aegis/crypto/x25519.hpp>

#include <openssl/evp.h>

#include <cstddef>
#include <memory>
#include <utility>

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

} // namespace

bool x25519_generate_key_pair(
    X25519KeyPair& key_pair
)
{
    EvpPkeyContext context{
        EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr)
    };

    if (!context) {
        return false;
    }

    if (EVP_PKEY_keygen_init(context.get()) != 1) {
        return false;
    }

    EVP_PKEY* generated_raw{nullptr};

    if (EVP_PKEY_keygen(context.get(), &generated_raw) != 1) {
        return false;
    }

    EvpPkey generated{generated_raw};

    X25519KeyPair candidate{};

    std::size_t private_length{candidate.private_key.size()};

    if (EVP_PKEY_get_raw_private_key(
            generated.get(),
            candidate.private_key.data(),
            &private_length
        ) != 1) {
        return false;
    }

    if (private_length != candidate.private_key.size()) {
        return false;
    }

    std::size_t public_length{candidate.public_key.size()};

    if (EVP_PKEY_get_raw_public_key(
            generated.get(),
            candidate.public_key.data(),
            &public_length
        ) != 1) {
        return false;
    }

    if (public_length != candidate.public_key.size()) {
        return false;
    }

    key_pair = std::move(candidate);
    return true;
}

bool x25519_derive_shared_secret(
    const X25519PrivateKey& local_private_key,
    const X25519PublicKey& peer_public_key,
    X25519SharedSecret& shared_secret
)
{
    EvpPkey local_key{
        EVP_PKEY_new_raw_private_key(
            EVP_PKEY_X25519,
            nullptr,
            local_private_key.data(),
            local_private_key.size()
        )
    };

    if (!local_key) {
        return false;
    }

    EvpPkey peer_key{
        EVP_PKEY_new_raw_public_key(
            EVP_PKEY_X25519,
            nullptr,
            peer_public_key.data(),
            peer_public_key.size()
        )
    };

    if (!peer_key) {
        return false;
    }

    EvpPkeyContext context{
        EVP_PKEY_CTX_new(local_key.get(), nullptr)
    };

    if (!context) {
        return false;
    }

    if (EVP_PKEY_derive_init(context.get()) != 1) {
        return false;
    }

    if (EVP_PKEY_derive_set_peer(
            context.get(),
            peer_key.get()
        ) != 1) {
        return false;
    }

    X25519SharedSecret candidate{};
    std::size_t secret_length{candidate.size()};

    if (EVP_PKEY_derive(
            context.get(),
            candidate.data(),
            &secret_length
        ) != 1) {
        return false;
    }

    if (secret_length != candidate.size()) {
        return false;
    }

    shared_secret = std::move(candidate);
    return true;
}

} // namespace aegis::crypto
