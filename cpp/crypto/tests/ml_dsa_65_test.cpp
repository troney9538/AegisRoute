#include <aegis/crypto/ml_dsa_65.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <iostream>
#include <string_view>
#include <type_traits>

namespace {

bool check(bool condition, std::string_view name)
{
    std::cout
        << (condition ? "PASS: " : "FAIL: ")
        << name << '\n';

    return condition;
}

} // namespace

int main()
{
    using namespace aegis::crypto;

    static_assert(ml_dsa_65_private_key_size == 4032);
    static_assert(ml_dsa_65_public_key_size == 1952);
    static_assert(ml_dsa_65_signature_size == 3309);

    static_assert(
        !std::is_copy_constructible_v<MlDsa65PrivateKey>
    );

    static_assert(
        !std::is_copy_assignable_v<MlDsa65PrivateKey>
    );

    bool success{true};

    MlDsa65KeyPair first{};
    MlDsa65KeyPair second{};

    const bool generated_first =
        ml_dsa_65_generate_key_pair(first);

    const bool generated_second =
        ml_dsa_65_generate_key_pair(second);

    success &= check(
        generated_first && generated_second,
        "Generate two ML-DSA-65 key pairs"
    );

    if (!generated_first || !generated_second) {
        return 1;
    }

    constexpr std::array<std::uint8_t, 10> message{
        'A', 'e', 'g', 'i', 's',
        'R', 'o', 'u', 't', 'e'
    };

    MlDsa65Signature signature{};

    const bool signed_message =
        ml_dsa_65_sign(
            first.private_key,
            message,
            signature
        );

    success &= check(
        signed_message,
        "Sign message"
    );

    if (!signed_message) {
        return 1;
    }

    success &= check(
        ml_dsa_65_verify(
            first.public_key,
            message,
            signature
        ),
        "Verify valid signature"
    );

    auto modified_message = message;
    modified_message[0] ^= 0x01U;

    success &= check(
        !ml_dsa_65_verify(
            first.public_key,
            modified_message,
            signature
        ),
        "Reject modified message"
    );

    auto modified_signature = signature;
    modified_signature[0] ^= 0x01U;

    success &= check(
        !ml_dsa_65_verify(
            first.public_key,
            message,
            modified_signature
        ),
        "Reject modified signature"
    );

    success &= check(
        !ml_dsa_65_verify(
            second.public_key,
            message,
            signature
        ),
        "Reject incorrect public key"
    );

    auto corrupted_public_key = first.public_key;
    corrupted_public_key[0] ^= 0x01U;

    success &= check(
        !ml_dsa_65_verify(
            corrupted_public_key,
            message,
            signature
        ),
        "Reject corrupted public key"
    );

    MlDsa65Signature zero_signature{};

    success &= check(
        !ml_dsa_65_verify(
            first.public_key,
            message,
            zero_signature
        ),
        "Reject zero-filled signature"
    );

    MlDsa65PublicKey zero_public_key{};

    success &= check(
        !ml_dsa_65_verify(
            zero_public_key,
            message,
            signature
        ),
        "Reject zero-filled public key"
    );

    MlDsa65PrivateKey zero_private_key{};
    MlDsa65Signature failed_signature{};
    failed_signature.fill(0xA5U);

    const bool invalid_signing =
        ml_dsa_65_sign(
            zero_private_key,
            message,
            failed_signature
        );

    success &= check(
        !invalid_signing,
        "Reject zero-filled private key"
    );

    success &= check(
        std::all_of(
            failed_signature.begin(),
            failed_signature.end(),
            [](std::uint8_t byte) {
                return byte == 0xA5U;
            }
        ),
        "Preserve signature output after signing failure"
    );

    std::cout
        << (success
            ? "SUCCESS: all ML-DSA-65 tests passed\n"
            : "FAILURE: ML-DSA-65 tests failed\n");

    return success ? 0 : 1;
}
