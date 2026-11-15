#include <aegis/crypto/hop_key.hpp>
#include <aegis/crypto/onion_layer.hpp>
#include <aegis/crypto/x25519.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <iostream>
#include <string_view>
#include <vector>

#include <openssl/crypto.h>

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

[[nodiscard]]
bool contains_marker(
    const std::vector<std::uint8_t>& bytes,
    const std::vector<std::uint8_t>& marker
)
{
    return std::search(
        bytes.begin(),
        bytes.end(),
        marker.begin(),
        marker.end()
    ) != bytes.end();
}

[[nodiscard]]
aegis::crypto::ChaCha20Poly1305Nonce make_nonce(
    std::uint8_t hop
)
{
    aegis::crypto::ChaCha20Poly1305Nonce nonce{};

    for (std::size_t index = 0; index < nonce.size(); ++index) {
        nonce[index] =
            static_cast<std::uint8_t>(
                (hop << 4U) + index
            );
    }

    return nonce;
}

} // namespace

int main()
{
    bool all_passed{true};

    constexpr std::uint64_t circuit_id{42};

    const auto message =
        to_bytes("AEGISROUTE TEST MESSAGE 001");

    const auto aad_a1 =
        to_bytes("AegisRoute/v1/circuit=42/relay=A1/sequence=1");

    const auto aad_a2 =
        to_bytes("AegisRoute/v1/circuit=42/relay=A2/sequence=1");

    const auto aad_a3 =
        to_bytes("AegisRoute/v1/circuit=42/relay=A3/sequence=1");

    aegis::crypto::X25519KeyPair client{};
    aegis::crypto::X25519KeyPair a1{};
    aegis::crypto::X25519KeyPair a2{};
    aegis::crypto::X25519KeyPair a3{};

    const bool keys_generated =
        aegis::crypto::x25519_generate_key_pair(client) &&
        aegis::crypto::x25519_generate_key_pair(a1) &&
        aegis::crypto::x25519_generate_key_pair(a2) &&
        aegis::crypto::x25519_generate_key_pair(a3);

    all_passed &=
        expect(
            keys_generated,
            "client and three relay X25519 key pairs generated"
        );

    aegis::crypto::HopKey client_a1_key{};
    aegis::crypto::HopKey client_a2_key{};
    aegis::crypto::HopKey client_a3_key{};

    aegis::crypto::HopKey relay_a1_key{};
    aegis::crypto::HopKey relay_a2_key{};
    aegis::crypto::HopKey relay_a3_key{};

    const bool client_keys_derived =
        aegis::crypto::derive_hop_key(
            client.private_key,
            a1.public_key,
            circuit_id,
            "A1",
            client_a1_key
        ) &&
        aegis::crypto::derive_hop_key(
            client.private_key,
            a2.public_key,
            circuit_id,
            "A2",
            client_a2_key
        ) &&
        aegis::crypto::derive_hop_key(
            client.private_key,
            a3.public_key,
            circuit_id,
            "A3",
            client_a3_key
        );

    const bool relay_keys_derived =
        aegis::crypto::derive_hop_key(
            a1.private_key,
            client.public_key,
            circuit_id,
            "A1",
            relay_a1_key
        ) &&
        aegis::crypto::derive_hop_key(
            a2.private_key,
            client.public_key,
            circuit_id,
            "A2",
            relay_a2_key
        ) &&
        aegis::crypto::derive_hop_key(
            a3.private_key,
            client.public_key,
            circuit_id,
            "A3",
            relay_a3_key
        );

    all_passed &=
        expect(
            client_keys_derived && relay_keys_derived,
            "three client and relay hop keys derived"
        );

    all_passed &=
        expect(
            (CRYPTO_memcmp(client_a1_key.data(), relay_a1_key.data(), client_a1_key.size()) == 0) &&
            (CRYPTO_memcmp(client_a2_key.data(), relay_a2_key.data(), client_a2_key.size()) == 0) &&
            (CRYPTO_memcmp(client_a3_key.data(), relay_a3_key.data(), client_a3_key.size()) == 0),
            "client and relays agree on all three hop keys"
        );

    all_passed &=
        expect(
            (CRYPTO_memcmp(client_a1_key.data(), client_a2_key.data(), client_a1_key.size()) != 0) &&
            (CRYPTO_memcmp(client_a1_key.data(), client_a3_key.data(), client_a1_key.size()) != 0) &&
            (CRYPTO_memcmp(client_a2_key.data(), client_a3_key.data(), client_a2_key.size()) != 0),
            "A1 A2 and A3 use distinct hop keys"
        );

    /*
     * Build the onion in reverse path order:
     *
     * A1 {
     *     A2 {
     *         A3 {
     *             MESSAGE
     *         }
     *     }
     * }
     */

    aegis::crypto::OnionLayer layer_a3{};

    const bool a3_encrypted =
        aegis::crypto::onion_layer_encrypt(
            client_a3_key,
            make_nonce(3),
            message,
            aad_a3,
            layer_a3
        );

    all_passed &=
        expect(
            a3_encrypted,
            "client encrypts innermost A3 layer"
        );

    aegis::crypto::SerializedOnionLayer serialized_a3{};

    const bool a3_serialized =
        aegis::crypto::serialize_onion_layer(
            layer_a3,
            serialized_a3
        );

    all_passed &=
        expect(
            a3_serialized,
            "A3 layer serializes for A2 encapsulation"
        );

    all_passed &=
        expect(
            !contains_marker(serialized_a3, message),
            "plaintext marker absent from serialized A3 layer"
        );

    aegis::crypto::OnionLayer layer_a2{};

    const bool a2_encrypted =
        aegis::crypto::onion_layer_encrypt(
            client_a2_key,
            make_nonce(2),
            serialized_a3,
            aad_a2,
            layer_a2
        );

    all_passed &=
        expect(
            a2_encrypted,
            "client encrypts A2 layer around A3 layer"
        );

    aegis::crypto::SerializedOnionLayer serialized_a2{};

    const bool a2_serialized =
        aegis::crypto::serialize_onion_layer(
            layer_a2,
            serialized_a2
        );

    all_passed &=
        expect(
            a2_serialized,
            "A2 layer serializes for A1 encapsulation"
        );

    all_passed &=
        expect(
            !contains_marker(serialized_a2, message),
            "plaintext marker absent from serialized A2 layer"
        );

    aegis::crypto::OnionLayer layer_a1{};

    const bool a1_encrypted =
        aegis::crypto::onion_layer_encrypt(
            client_a1_key,
            make_nonce(1),
            serialized_a2,
            aad_a1,
            layer_a1
        );

    all_passed &=
        expect(
            a1_encrypted,
            "client encrypts outermost A1 layer"
        );

    aegis::crypto::SerializedOnionLayer wire_payload{};

    const bool a1_serialized =
        aegis::crypto::serialize_onion_layer(
            layer_a1,
            wire_payload
        );

    all_passed &=
        expect(
            a1_serialized,
            "outer A1 layer serializes as wire payload"
        );

    all_passed &=
        expect(
            !contains_marker(wire_payload, message),
            "wire payload contains no plaintext marker"
        );

    /*
     * Peel the onion in forward path order.
     */

    aegis::crypto::OnionLayer received_a1{};

    const bool a1_parsed =
        aegis::crypto::deserialize_onion_layer(
            wire_payload,
            received_a1
        );

    std::vector<std::uint8_t> after_a1{};

    const bool a1_decrypted =
        a1_parsed &&
        aegis::crypto::onion_layer_decrypt(
            relay_a1_key,
            received_a1,
            aad_a1,
            after_a1
        );

    all_passed &=
        expect(
            a1_decrypted,
            "A1 removes exactly its onion layer"
        );

    all_passed &=
        expect(
            !contains_marker(after_a1, message),
            "plaintext remains hidden after A1"
        );

    aegis::crypto::OnionLayer received_a2{};

    const bool a2_parsed =
        aegis::crypto::deserialize_onion_layer(
            after_a1,
            received_a2
        );

    std::vector<std::uint8_t> after_a2{};

    const bool a2_decrypted =
        a2_parsed &&
        aegis::crypto::onion_layer_decrypt(
            relay_a2_key,
            received_a2,
            aad_a2,
            after_a2
        );

    all_passed &=
        expect(
            a2_decrypted,
            "A2 removes exactly its onion layer"
        );

    all_passed &=
        expect(
            !contains_marker(after_a2, message),
            "plaintext remains hidden after A2"
        );

    aegis::crypto::OnionLayer received_a3{};

    const bool a3_parsed =
        aegis::crypto::deserialize_onion_layer(
            after_a2,
            received_a3
        );

    std::vector<std::uint8_t> recovered{};

    const bool a3_decrypted =
        a3_parsed &&
        aegis::crypto::onion_layer_decrypt(
            relay_a3_key,
            received_a3,
            aad_a3,
            recovered
        );

    all_passed &=
        expect(
            a3_decrypted,
            "A3 removes final onion layer"
        );

    all_passed &=
        expect(
            recovered == message,
            "A3 recovers original AegisRoute test message"
        );

    /*
     * Tamper with the outer layer and verify A1 fails closed.
     */

    auto tampered_wire = wire_payload;

    if (tampered_wire.size() >
        aegis::crypto::onion_layer_header_size) {
        tampered_wire[
            aegis::crypto::onion_layer_header_size
        ] ^= 0x01U;
    }

    aegis::crypto::OnionLayer tampered_layer{};

    const bool tampered_parsed =
        aegis::crypto::deserialize_onion_layer(
            tampered_wire,
            tampered_layer
        );

    std::vector<std::uint8_t> rejected{
        0xaa, 0xbb, 0xcc
    };

    const auto preserved = rejected;

    const bool tampered_decrypted =
        tampered_parsed &&
        aegis::crypto::onion_layer_decrypt(
            relay_a1_key,
            tampered_layer,
            aad_a1,
            rejected
        );

    all_passed &=
        expect(
            !tampered_decrypted,
            "A1 rejects tampered outer onion layer"
        );

    all_passed &=
        expect(
            rejected == preserved,
            "tampered onion releases no plaintext"
        );

    if (!all_passed) {
        std::cerr << "Three-hop onion tests: FAILED\n";
        return 1;
    }

    std::cout << "Three-hop onion tests: PASS\n";
    return 0;
}
