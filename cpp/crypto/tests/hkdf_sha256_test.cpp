#include <aegis/crypto/hkdf_sha256.hpp>

#include <openssl/crypto.h>

#include <array>
#include <cstdint>
#include <iostream>
#include <string_view>

namespace {

[[nodiscard]]
bool expect(bool condition, std::string_view description)
{
    if (!condition) {
        std::cerr << "FAIL: " << description << '\n';
        return false;
    }

    std::cout << "PASS: " << description << '\n';
    return true;
}

} // namespace

int main()
{
    bool all_passed{true};

    // RFC 5869 Test Case 1
    const std::array<std::uint8_t, 22> ikm{
        0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
        0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
        0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b
    };

    const std::array<std::uint8_t, 13> salt{
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
        0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c
    };

    const std::array<std::uint8_t, 10> info{
        0xf0, 0xf1, 0xf2, 0xf3, 0xf4,
        0xf5, 0xf6, 0xf7, 0xf8, 0xf9
    };

    // First 32 bytes of RFC 5869 Test Case 1 OKM.
    const std::array<std::uint8_t, 32> expected{
        0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a,
        0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36, 0x2f, 0x2a,
        0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c,
        0x5d, 0xb0, 0x2d, 0x56, 0xec, 0xc4, 0xc5, 0xbf
    };

    aegis::crypto::HkdfSha256Key derived{};

    const bool derive_success =
        aegis::crypto::hkdf_sha256_derive_key(
            ikm,
            salt,
            info,
            derived
        );

    all_passed &=
        expect(
            derive_success,
            "HKDF-SHA-256 derivation succeeds"
        );

    all_passed &=
        expect(
            CRYPTO_memcmp(derived.data(), expected.data(), derived.size()) == 0,
            "RFC 5869 Test Case 1 output matches"
        );

    auto different_info = info;
    different_info[0] ^= 0x01U;

    aegis::crypto::HkdfSha256Key different_info_key{};

    const bool different_info_success =
        aegis::crypto::hkdf_sha256_derive_key(
            ikm,
            salt,
            different_info,
            different_info_key
        );

    all_passed &=
        expect(
            different_info_success,
            "derivation with different info succeeds"
        );

    all_passed &=
        expect(
            CRYPTO_memcmp(different_info_key.data(), derived.data(), derived.size()) != 0,
            "different info produces different derived key"
        );

    auto different_salt = salt;
    different_salt[0] ^= 0x01U;

    aegis::crypto::HkdfSha256Key different_salt_key{};

    const bool different_salt_success =
        aegis::crypto::hkdf_sha256_derive_key(
            ikm,
            different_salt,
            info,
            different_salt_key
        );

    all_passed &=
        expect(
            different_salt_success,
            "derivation with different salt succeeds"
        );

    all_passed &=
        expect(
            CRYPTO_memcmp(different_salt_key.data(), derived.data(), derived.size()) != 0,
            "different salt produces different derived key"
        );

    if (!all_passed) {
        std::cerr << "HKDF-SHA-256 tests: FAILED\n";
        return 1;
    }

    std::cout << "HKDF-SHA-256 tests: PASS\n";
    return 0;
}
