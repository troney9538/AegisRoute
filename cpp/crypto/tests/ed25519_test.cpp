#include <aegis/crypto/ed25519.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <iostream>
#include <span>
#include <string_view>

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

    bool success{true};

    Ed25519KeyPair first{};
    Ed25519KeyPair second{};

    const bool generated_first =
        ed25519_generate_key_pair(first);

    const bool generated_second =
        ed25519_generate_key_pair(second);

    success &= check(
        generated_first && generated_second,
        "Generate two Ed25519 key pairs"
    );

    if (!generated_first || !generated_second) {
        return 1;
    }

    constexpr std::array<std::uint8_t, 5> message{
        'A', 'e', 'g', 'i', 's'
    };

    Ed25519Signature signature{};

    const bool signed_message =
        ed25519_sign(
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
        ed25519_verify(
            first.public_key,
            message,
            signature
        ),
        "Verify valid signature"
    );

    auto modified_message = message;
    modified_message[0] ^= 0x01U;

    success &= check(
        !ed25519_verify(
            first.public_key,
            modified_message,
            signature
        ),
        "Reject modified message"
    );

    auto modified_signature = signature;
    modified_signature[0] ^= 0x01U;

    success &= check(
        !ed25519_verify(
            first.public_key,
            message,
            modified_signature
        ),
        "Reject modified signature"
    );

    success &= check(
        !ed25519_verify(
            second.public_key,
            message,
            signature
        ),
        "Reject incorrect public key"
    );

    // RFC 8032, Section 7.1, Ed25519 test vector 1.
    // The message is empty.
    constexpr Ed25519PrivateKey rfc_private{
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60,
        0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
        0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19,
        0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60
    };

    constexpr Ed25519PublicKey rfc_public{
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7,
        0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
        0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25,
        0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a
    };

    constexpr Ed25519Signature rfc_signature{
        0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72,
        0x90, 0x86, 0xe2, 0xcc, 0x80, 0x6e, 0x82, 0x8a,
        0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5, 0xd9, 0x74,
        0xd8, 0x73, 0xe0, 0x65, 0x22, 0x49, 0x01, 0x55,
        0x5f, 0xb8, 0x82, 0x15, 0x90, 0xa3, 0x3b, 0xac,
        0xc6, 0x1e, 0x39, 0x70, 0x1c, 0xf9, 0xb4, 0x6b,
        0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b, 0xbe, 0x24,
        0x65, 0x51, 0x41, 0x43, 0x8e, 0x7a, 0x10, 0x0b
    };

    constexpr std::array<std::uint8_t, 0> empty_message{};

    Ed25519Signature calculated_signature{};

    const bool rfc_signed =
        ed25519_sign(
            rfc_private,
            empty_message,
            calculated_signature
        );

    success &= check(
        rfc_signed &&
        calculated_signature == rfc_signature,
        "RFC 8032 known-answer signing test"
    );

    success &= check(
        ed25519_verify(
            rfc_public,
            empty_message,
            rfc_signature
        ),
        "RFC 8032 known-answer verification test"
    );

    std::cout
        << (success
            ? "SUCCESS: all Ed25519 tests passed\n"
            : "FAILURE: Ed25519 tests failed\n");

    return success ? 0 : 1;
}
