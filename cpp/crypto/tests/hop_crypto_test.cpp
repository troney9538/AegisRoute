#include <aegis/crypto/chacha20_poly1305.hpp>
#include <aegis/crypto/hop_key.hpp>
#include <aegis/crypto/x25519.hpp>

#include <openssl/crypto.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <iostream>
#include <string_view>
#include <vector>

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

[[nodiscard]]
std::vector<std::uint8_t> to_bytes(std::string_view text)
{
    return {
        reinterpret_cast<const std::uint8_t*>(text.data()),
        reinterpret_cast<const std::uint8_t*>(text.data()) + text.size()
    };
}

} // namespace

int main()
{
    bool all_passed{true};

    constexpr std::uint64_t circuit_id{42};
    constexpr std::string_view relay_id{"A1"};

    const auto plaintext =
        to_bytes("AEGISROUTE TEST MESSAGE 001");

    const auto aad =
        to_bytes("AegisRoute/v1/circuit=42/relay=A1/sequence=1");

    aegis::crypto::X25519KeyPair client{};
    aegis::crypto::X25519KeyPair relay{};

    const bool client_generated =
        aegis::crypto::x25519_generate_key_pair(client);

    const bool relay_generated =
        aegis::crypto::x25519_generate_key_pair(relay);

    all_passed &=
        expect(
            client_generated && relay_generated,
            "client and relay X25519 key generation succeeds"
        );

    aegis::crypto::HopKey client_key{};
    aegis::crypto::HopKey relay_key{};

    const bool client_derived =
        aegis::crypto::derive_hop_key(
            client.private_key,
            relay.public_key,
            circuit_id,
            relay_id,
            client_key
        );

    const bool relay_derived =
        aegis::crypto::derive_hop_key(
            relay.private_key,
            client.public_key,
            circuit_id,
            relay_id,
            relay_key
        );

    all_passed &=
        expect(
            client_derived && relay_derived,
            "both endpoints derive hop keys"
        );

    all_passed &=
        expect(
            CRYPTO_memcmp(client_key.data(), relay_key.data(), client_key.size()) == 0,
            "client and relay derive identical hop key"
        );

    aegis::crypto::ChaCha20Poly1305Nonce nonce{};

    for (std::size_t index = 0; index < nonce.size(); ++index) {
        nonce[index] =
            static_cast<std::uint8_t>(0xa0U + index);
    }

    aegis::crypto::ChaCha20Poly1305Ciphertext encrypted{};

    const bool encryption_success =
        aegis::crypto::chacha20_poly1305_encrypt(
            client_key,
            nonce,
            plaintext,
            aad,
            encrypted
        );

    all_passed &=
        expect(
            encryption_success,
            "client encrypts payload with derived hop key"
        );

    all_passed &=
        expect(
            encrypted.ciphertext != plaintext,
            "encrypted payload differs from plaintext"
        );

    const bool plaintext_hidden =
        std::search(
            encrypted.ciphertext.begin(),
            encrypted.ciphertext.end(),
            plaintext.begin(),
            plaintext.end()
        ) == encrypted.ciphertext.end();

    all_passed &=
        expect(
            plaintext_hidden,
            "ciphertext does not contain plaintext marker"
        );

    std::vector<std::uint8_t> recovered{};

    const bool decryption_success =
        aegis::crypto::chacha20_poly1305_decrypt(
            relay_key,
            nonce,
            encrypted.ciphertext,
            aad,
            encrypted.tag,
            recovered
        );

    all_passed &=
        expect(
            decryption_success,
            "relay authenticates and decrypts payload"
        );

    all_passed &=
        expect(
            recovered == plaintext,
            "relay recovers original AegisRoute test message"
        );

    auto tampered_ciphertext = encrypted.ciphertext;

    if (!tampered_ciphertext.empty()) {
        tampered_ciphertext[0] ^= 0x01U;
    }

    std::vector<std::uint8_t> rejected_plaintext{
        0x5a, 0x5a, 0x5a
    };

    const auto preserved_output = rejected_plaintext;

    const bool tampered_accepted =
        aegis::crypto::chacha20_poly1305_decrypt(
            relay_key,
            nonce,
            tampered_ciphertext,
            aad,
            encrypted.tag,
            rejected_plaintext
        );

    all_passed &=
        expect(
            !tampered_accepted,
            "relay rejects tampered ciphertext"
        );

    all_passed &=
        expect(
            rejected_plaintext == preserved_output,
            "authentication failure releases no plaintext"
        );

    if (!all_passed) {
        std::cerr << "Hop crypto integration tests: FAILED\n";
        return 1;
    }

    std::cout << "Hop crypto integration tests: PASS\n";
    return 0;
}
