#include <aegis/crypto/hybrid_signature.hpp>

#include <utility>

namespace aegis::crypto {

bool hybrid_sign(
    const Ed25519PrivateKey& ed25519_private_key,
    const MlDsa65PrivateKey& ml_dsa_65_private_key,
    std::span<const std::uint8_t> message,
    HybridSignature& signature
)
{
    HybridSignature candidate{};

    if (!ed25519_sign(
            ed25519_private_key,
            message,
            candidate.ed25519
        )) {
        return false;
    }

    if (!ml_dsa_65_sign(
            ml_dsa_65_private_key,
            message,
            candidate.ml_dsa_65
        )) {
        return false;
    }

    signature = std::move(candidate);
    return true;
}


bool hybrid_verify(
    const HybridPublicKeys& public_keys,
    std::span<const std::uint8_t> message,
    const HybridSignature& signature
)
{
    // Both algorithms are mandatory.
    // Failure of either verification rejects authentication.

    if (!ed25519_verify(
            public_keys.ed25519,
            message,
            signature.ed25519
        )) {
        return false;
    }

    if (!ml_dsa_65_verify(
            public_keys.ml_dsa_65,
            message,
            signature.ml_dsa_65
        )) {
        return false;
    }

    return true;
}

} // namespace aegis::crypto
