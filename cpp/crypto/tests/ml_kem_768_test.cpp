#include <openssl/crypto.h>
#include <aegis/crypto/ml_kem_768.hpp>

#include <algorithm>
#include <cstdint>
#include <iostream>
#include <string_view>

namespace {

bool expect(
    bool condition,
    std::string_view description)
{
    if (!condition) {
        std::cerr << "FAIL: " << description << '\n';
        return false;
    }

    std::cout << "PASS: " << description << '\n';
    return true;
}

template <typename Array>
bool is_all_zero(const Array& value)
{
    return std::all_of(
        value.data(),
        value.data() + value.size(),
        [](std::uint8_t byte) {
            return byte == 0;
        });
}

} // namespace


template <std::size_t Size>
bool secure_equal(
    const aegis::crypto::SecureBuffer<Size>& left,
    const aegis::crypto::SecureBuffer<Size>& right)
{
    return CRYPTO_memcmp(
        left.data(),
        right.data(),
        Size) == 0;
}

int main()
{
    using namespace aegis::crypto;

    bool all_passed{true};

    MlKem768KeyPair alice{};
    MlKem768KeyPair bob{};

    const bool alice_generated =
        ml_kem_768_generate_key_pair(alice);

    const bool bob_generated =
        ml_kem_768_generate_key_pair(bob);

    all_passed &= expect(
        alice_generated,
        "Alice ML-KEM-768 key generation");

    all_passed &= expect(
        bob_generated,
        "Bob ML-KEM-768 key generation");

    if (!alice_generated || !bob_generated) {
        return 1;
    }

    all_passed &= expect(
        !is_all_zero(alice.public_key),
        "Alice public key is nonzero");

    all_passed &= expect(
        alice.public_key != bob.public_key,
        "Independent keypairs differ");

    MlKem768Ciphertext ciphertext{};
    MlKem768SharedSecret encapsulated_secret{};
    MlKem768SharedSecret decapsulated_secret{};

    const bool encapsulated =
        ml_kem_768_encapsulate(
            alice.public_key,
            ciphertext,
            encapsulated_secret);

    all_passed &= expect(
        encapsulated,
        "Encapsulation succeeds");

    if (!encapsulated) {
        return 1;
    }

    all_passed &= expect(
        !is_all_zero(ciphertext),
        "Ciphertext is nonzero");

    all_passed &= expect(
        !is_all_zero(encapsulated_secret),
        "Encapsulated shared secret is nonzero");

    const bool decapsulated =
        ml_kem_768_decapsulate(
            alice.private_key,
            ciphertext,
            decapsulated_secret);

    all_passed &= expect(
        decapsulated,
        "Decapsulation succeeds");

    if (!decapsulated) {
        return 1;
    }

    all_passed &= expect(
        secure_equal(encapsulated_secret, decapsulated_secret),
        "Both parties derive identical shared secrets");

    MlKem768Ciphertext second_ciphertext{};
    MlKem768SharedSecret second_secret{};

    const bool second_encapsulation =
        ml_kem_768_encapsulate(
            alice.public_key,
            second_ciphertext,
            second_secret);

    all_passed &= expect(
        second_encapsulation,
        "Second encapsulation succeeds");

    if (second_encapsulation) {
        all_passed &= expect(
            ciphertext != second_ciphertext,
            "Independent encapsulations produce different ciphertexts");

        all_passed &= expect(
            !secure_equal(encapsulated_secret, second_secret),
            "Independent encapsulations produce different secrets");
    }

    MlKem768SharedSecret wrong_key_secret{};

    const bool wrong_key_decapsulation =
        ml_kem_768_decapsulate(
            bob.private_key,
            ciphertext,
            wrong_key_secret);

    all_passed &= expect(
        !wrong_key_decapsulation ||
            !secure_equal(wrong_key_secret, encapsulated_secret),
        "Incorrect private key cannot reproduce shared secret");

    // ML-KEM implicit rejection:
    // A modified ciphertext must not reproduce the
    // original shared secret, even if decapsulation succeeds.
    MlKem768Ciphertext modified_ciphertext = ciphertext;
    modified_ciphertext[0] ^= 0x01;

    MlKem768SharedSecret modified_secret{};

    const bool modified_decapsulation =
        ml_kem_768_decapsulate(
            alice.private_key,
            modified_ciphertext,
            modified_secret);

    all_passed &= expect(
        !modified_decapsulation ||
            !secure_equal(modified_secret, encapsulated_secret),
        "Modified ciphertext cannot reproduce original secret");

    // Reject a noncanonical ML-KEM public-key coefficient.
    MlKem768PublicKey noncanonical_key = alice.public_key;

    noncanonical_key[0] = 0xFF;
    noncanonical_key[1] =
        static_cast<std::uint8_t>(
            noncanonical_key[1] | 0x0F);

    MlKem768Ciphertext rejected_ciphertext{};
    MlKem768SharedSecret rejected_secret{};

    rejected_ciphertext.fill(0xA5);
    std::fill_n(rejected_secret.data(), rejected_secret.size(), 0x5A);

    const bool noncanonical_accepted =
        ml_kem_768_encapsulate(
            noncanonical_key,
            rejected_ciphertext,
            rejected_secret);

    all_passed &= expect(
        !noncanonical_accepted,
        "Noncanonical public key is rejected");

    all_passed &= expect(
        std::all_of(
            rejected_ciphertext.begin(),
            rejected_ciphertext.end(),
            [](std::uint8_t byte) {
                return byte == 0xA5;
            }),
        "Rejected key preserves ciphertext output");

    all_passed &= expect(
        std::all_of(
            rejected_secret.data(),
            rejected_secret.data() + rejected_secret.size(),
            [](std::uint8_t byte) {
                return byte == 0x5A;
            }),
        "Rejected key preserves shared-secret output");

    if (!all_passed) {
        std::cerr << "ML-KEM-768 tests: FAILED\n";
        return 1;
    }

    std::cout << "ML-KEM-768 tests: PASS\n";
    return 0;
}
