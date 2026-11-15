#include <aegis/crypto/hybrid_signature.hpp>

#include <array>
#include <cstdint>
#include <iostream>

int main()
{
    using namespace aegis::crypto;

    int passed = 0;

    const auto check = [&passed](
        bool condition,
        const char* description
    ) -> bool {
        if (!condition) {
            std::cerr << "FAIL: " << description << '\n';
            return false;
        }

        std::cout << "PASS: " << description << '\n';
        ++passed;
        return true;
    };

    Ed25519KeyPair ed_keys{};
    Ed25519KeyPair other_ed_keys{};
    MlDsa65KeyPair ml_keys{};
    MlDsa65KeyPair other_ml_keys{};

    if (!check(
            ed25519_generate_key_pair(ed_keys) &&
            ed25519_generate_key_pair(other_ed_keys) &&
            ml_dsa_65_generate_key_pair(ml_keys) &&
            ml_dsa_65_generate_key_pair(other_ml_keys),
            "Generate all test key pairs"
        )) {
        return 1;
    }

    constexpr std::array<std::uint8_t, 8> message{
        0x41, 0x65, 0x67, 0x69,
        0x73, 0x52, 0x6f, 0x75
    };

    HybridSignature signature{};

    if (!check(
            hybrid_sign(
                ed_keys.private_key,
                ml_keys.private_key,
                message,
                signature
            ),
            "Generate both signatures"
        )) {
        return 1;
    }

    const HybridPublicKeys public_keys{
        ed_keys.public_key,
        ml_keys.public_key
    };

    if (!check(
            hybrid_verify(public_keys, message, signature),
            "Accept valid dual signature"
        )) {
        return 1;
    }

    auto modified_message = message;
    modified_message[0] ^= 0x01;

    if (!check(
            !hybrid_verify(
                public_keys,
                modified_message,
                signature
            ),
            "Reject modified message"
        )) {
        return 1;
    }

    auto bad_ed_signature = signature;
    bad_ed_signature.ed25519[0] ^= 0x01;

    if (!check(
            !hybrid_verify(
                public_keys,
                message,
                bad_ed_signature
            ),
            "Reject tampered Ed25519 signature"
        )) {
        return 1;
    }

    auto bad_ml_signature = signature;
    bad_ml_signature.ml_dsa_65[0] ^= 0x01;

    if (!check(
            !hybrid_verify(
                public_keys,
                message,
                bad_ml_signature
            ),
            "Reject tampered ML-DSA-65 signature"
        )) {
        return 1;
    }

    auto wrong_ed_keys = public_keys;
    wrong_ed_keys.ed25519 = other_ed_keys.public_key;

    if (!check(
            !hybrid_verify(
                wrong_ed_keys,
                message,
                signature
            ),
            "Reject incorrect Ed25519 public key"
        )) {
        return 1;
    }

    auto wrong_ml_keys = public_keys;
    wrong_ml_keys.ml_dsa_65 = other_ml_keys.public_key;

    if (!check(
            !hybrid_verify(
                wrong_ml_keys,
                message,
                signature
            ),
            "Reject incorrect ML-DSA-65 public key"
        )) {
        return 1;
    }

    auto missing_ed = signature;
    missing_ed.ed25519.fill(0);

    if (!check(
            !hybrid_verify(
                public_keys,
                message,
                missing_ed
            ),
            "Reject missing Ed25519 signature"
        )) {
        return 1;
    }

    auto missing_ml = signature;
    missing_ml.ml_dsa_65.fill(0);

    if (!check(
            !hybrid_verify(
                public_keys,
                message,
                missing_ml
            ),
            "Reject missing ML-DSA-65 signature"
        )) {
        return 1;
    }

    const HybridSignature empty_signature{};

    if (!check(
            !hybrid_verify(
                public_keys,
                message,
                empty_signature
            ),
            "Reject both signatures missing"
        )) {
        return 1;
    }

    MlDsa65PrivateKey invalid_ml_private_key{};
    HybridSignature preserved_signature = signature;

    const bool signing_result = hybrid_sign(
        ed_keys.private_key,
        invalid_ml_private_key,
        message,
        preserved_signature
    );

    const bool unchanged =
        preserved_signature.ed25519 == signature.ed25519 &&
        preserved_signature.ml_dsa_65 == signature.ml_dsa_65;

    if (!check(
            !signing_result && unchanged,
            "Preserve output after ML-DSA-65 signing failure"
        )) {
        return 1;
    }

    std::cout
        << "HYBRID SIGNATURE TESTS: PASS ("
        << passed << "/12)\n";

    return 0;
}
