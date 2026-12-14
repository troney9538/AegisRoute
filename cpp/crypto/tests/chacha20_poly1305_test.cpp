#include <aegis/crypto/chacha20_poly1305.hpp>

#include <algorithm>
#include <cstdint>
#include <iostream>
#include <span>
#include <string_view>
#include <vector>

namespace {

using aegis::crypto::ChaCha20Poly1305Ciphertext;
using aegis::crypto::ChaCha20Poly1305Key;
using aegis::crypto::ChaCha20Poly1305Nonce;

[[nodiscard]]
std::vector<std::uint8_t> bytes_from_string(std::string_view text)
{
    return {
        reinterpret_cast<const std::uint8_t*>(text.data()),
        reinterpret_cast<const std::uint8_t*>(text.data()) + text.size()
    };
}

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

    ChaCha20Poly1305Key key{};
    for (std::size_t index{0}; index < key.size(); ++index) {
        key.data()[index] = static_cast<std::uint8_t>(index);
    }

    ChaCha20Poly1305Nonce nonce{};
    for (std::size_t index{0}; index < nonce.size(); ++index) {
        nonce[index] = static_cast<std::uint8_t>(0xA0U + index);
    }

    const auto plaintext =
        bytes_from_string("AEGISROUTE TEST MESSAGE 001");

    const auto aad =
        bytes_from_string("circuit=42;sequence=1;version=1");

    ChaCha20Poly1305Ciphertext encrypted{};

    const bool encryption_success =
        aegis::crypto::chacha20_poly1305_encrypt(
            key,
            nonce,
            plaintext,
            aad,
            encrypted
        );

    all_passed &=
        expect(
            encryption_success,
            "ChaCha20-Poly1305 encryption succeeds"
        );

    all_passed &=
        expect(
            encrypted.ciphertext.size() == plaintext.size(),
            "ciphertext length matches plaintext length"
        );

    all_passed &=
        expect(
            encrypted.ciphertext != plaintext,
            "ciphertext differs from plaintext"
        );

    std::vector<std::uint8_t> decrypted{};

    const bool decryption_success =
        aegis::crypto::chacha20_poly1305_decrypt(
            key,
            nonce,
            encrypted.ciphertext,
            aad,
            encrypted.tag,
            decrypted
        );

    all_passed &=
        expect(
            decryption_success,
            "valid ciphertext and tag authenticate"
        );

    all_passed &=
        expect(
            decrypted == plaintext,
            "decryption recovers original plaintext"
        );

    auto tampered_ciphertext = encrypted.ciphertext;

    if (!tampered_ciphertext.empty()) {
        tampered_ciphertext[0] ^= 0x01U;
    }

    auto preserved_plaintext =
        bytes_from_string("DO NOT OVERWRITE");

    const auto preserved_before_ciphertext_test =
        preserved_plaintext;

    const bool tampered_ciphertext_accepted =
        aegis::crypto::chacha20_poly1305_decrypt(
            key,
            nonce,
            tampered_ciphertext,
            aad,
            encrypted.tag,
            preserved_plaintext
        );

    all_passed &=
        expect(
            !tampered_ciphertext_accepted,
            "modified ciphertext is rejected"
        );

    all_passed &=
        expect(
            preserved_plaintext ==
                preserved_before_ciphertext_test,
            "authentication failure does not release plaintext"
        );

    auto tampered_tag = encrypted.tag;
    tampered_tag[0] ^= 0x01U;

    preserved_plaintext =
        bytes_from_string("DO NOT OVERWRITE");

    const auto preserved_before_tag_test =
        preserved_plaintext;

    const bool tampered_tag_accepted =
        aegis::crypto::chacha20_poly1305_decrypt(
            key,
            nonce,
            encrypted.ciphertext,
            aad,
            tampered_tag,
            preserved_plaintext
        );

    all_passed &=
        expect(
            !tampered_tag_accepted,
            "modified authentication tag is rejected"
        );

    all_passed &=
        expect(
            preserved_plaintext == preserved_before_tag_test,
            "tag failure does not release plaintext"
        );

    auto tampered_aad = aad;
    tampered_aad[0] ^= 0x01U;

    preserved_plaintext =
        bytes_from_string("DO NOT OVERWRITE");

    const auto preserved_before_aad_test =
        preserved_plaintext;

    const bool tampered_aad_accepted =
        aegis::crypto::chacha20_poly1305_decrypt(
            key,
            nonce,
            encrypted.ciphertext,
            tampered_aad,
            encrypted.tag,
            preserved_plaintext
        );

    all_passed &=
        expect(
            !tampered_aad_accepted,
            "modified associated data is rejected"
        );

    all_passed &=
        expect(
            preserved_plaintext == preserved_before_aad_test,
            "AAD authentication failure does not release plaintext"
        );

    if (!all_passed) {
        std::cerr << "ChaCha20-Poly1305 tests: FAILED\n";
        return 1;
    }

    std::cout << "ChaCha20-Poly1305 tests: PASS\n";
    return 0;
}
