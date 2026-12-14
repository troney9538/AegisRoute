#include <aegis/crypto/hkdf_sha256.hpp>

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>

#include <array>
#include <cstdint>
#include <memory>
#include <utility>

namespace aegis::crypto {
namespace {

struct EvpKdfDeleter
{
    void operator()(EVP_KDF* kdf) const noexcept
    {
        EVP_KDF_free(kdf);
    }
};

struct EvpKdfContextDeleter
{
    void operator()(EVP_KDF_CTX* context) const noexcept
    {
        EVP_KDF_CTX_free(context);
    }
};

using EvpKdf =
    std::unique_ptr<EVP_KDF, EvpKdfDeleter>;

using EvpKdfContext =
    std::unique_ptr<EVP_KDF_CTX, EvpKdfContextDeleter>;

} // namespace

bool hkdf_sha256_derive_key(
    std::span<const std::uint8_t> input_key_material,
    std::span<const std::uint8_t> salt,
    std::span<const std::uint8_t> info,
    HkdfSha256Key& derived_key
)
{
    EvpKdf kdf{
        EVP_KDF_fetch(nullptr, "HKDF", nullptr)
    };

    if (!kdf) {
        return false;
    }

    EvpKdfContext context{
        EVP_KDF_CTX_new(kdf.get())
    };

    if (!context) {
        return false;
    }

    char digest_name[] = "SHA256";

    std::array<OSSL_PARAM, 5> params{};
    std::size_t parameter_count{0};

    params[parameter_count++] =
        OSSL_PARAM_construct_utf8_string(
            OSSL_KDF_PARAM_DIGEST,
            digest_name,
            0
        );

    params[parameter_count++] =
        OSSL_PARAM_construct_octet_string(
            OSSL_KDF_PARAM_KEY,
            const_cast<std::uint8_t*>(
                input_key_material.data()
            ),
            input_key_material.size()
        );

    if (!salt.empty()) {
        params[parameter_count++] =
            OSSL_PARAM_construct_octet_string(
                OSSL_KDF_PARAM_SALT,
                const_cast<std::uint8_t*>(salt.data()),
                salt.size()
            );
    }

    if (!info.empty()) {
        params[parameter_count++] =
            OSSL_PARAM_construct_octet_string(
                OSSL_KDF_PARAM_INFO,
                const_cast<std::uint8_t*>(info.data()),
                info.size()
            );
    }

    params[parameter_count] =
        OSSL_PARAM_construct_end();

    HkdfSha256Key candidate{};

    if (EVP_KDF_derive(
            context.get(),
            candidate.data(),
            candidate.size(),
            params.data()
        ) != 1) {
        return false;
    }

    derived_key = std::move(candidate);
    return true;
}

} // namespace aegis::crypto
