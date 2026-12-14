#include <aegis/crypto/hop_key.hpp>
#include <aegis/crypto/x25519.hpp>

#include <openssl/crypto.h>

#include <algorithm>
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

template <typename Array>
[[nodiscard]]
bool is_all_zero(const Array& value)
{
    return std::all_of(
        value.data(),
        value.data() + value.size(),
        [](std::uint8_t byte) {
            return byte == 0;
        }
    );
}


[[nodiscard]]
bool secure_equal(
    const aegis::crypto::HopKey& left,
    const aegis::crypto::HopKey& right)
{
    return CRYPTO_memcmp(
        left.data(),
        right.data(),
        left.size()
    ) == 0;
}

} // namespace

int main()
{
    bool all_passed{true};

    aegis::crypto::X25519KeyPair client{};
    aegis::crypto::X25519KeyPair relay{};

    const bool client_generated =
        aegis::crypto::x25519_generate_key_pair(client);

    const bool relay_generated =
        aegis::crypto::x25519_generate_key_pair(relay);

    all_passed &=
        expect(
            client_generated,
            "client X25519 key pair generation succeeds"
        );

    all_passed &=
        expect(
            relay_generated,
            "relay X25519 key pair generation succeeds"
        );

    aegis::crypto::HopKey client_key{};
    aegis::crypto::HopKey relay_key{};

    const bool client_derived =
        aegis::crypto::derive_hop_key(
            client.private_key,
            relay.public_key,
            42,
            "A1",
            client_key
        );

    const bool relay_derived =
        aegis::crypto::derive_hop_key(
            relay.private_key,
            client.public_key,
            42,
            "A1",
            relay_key
        );

    all_passed &=
        expect(
            client_derived,
            "client derives A1 hop key"
        );

    all_passed &=
        expect(
            relay_derived,
            "relay derives A1 hop key"
        );

    all_passed &=
        expect(
            !is_all_zero(client_key),
            "derived hop key is nonzero"
        );

    all_passed &=
        expect(
            secure_equal(client_key, relay_key),
            "client and relay derive identical A1 hop key"
        );

    aegis::crypto::HopKey different_relay_key{};

    const bool different_relay_derived =
        aegis::crypto::derive_hop_key(
            client.private_key,
            relay.public_key,
            42,
            "A2",
            different_relay_key
        );

    all_passed &=
        expect(
            different_relay_derived,
            "derivation with different relay ID succeeds"
        );

    all_passed &=
        expect(
            !secure_equal(different_relay_key, client_key),
            "different relay ID produces different hop key"
        );

    aegis::crypto::HopKey different_circuit_key{};

    const bool different_circuit_derived =
        aegis::crypto::derive_hop_key(
            client.private_key,
            relay.public_key,
            43,
            "A1",
            different_circuit_key
        );

    all_passed &=
        expect(
            different_circuit_derived,
            "derivation with different circuit ID succeeds"
        );

    all_passed &=
        expect(
            !secure_equal(different_circuit_key, client_key),
            "different circuit ID produces different hop key"
        );

    aegis::crypto::HopKey rejected_output{};
    std::fill_n(rejected_output.data(), rejected_output.size(), 0x5a);


    const bool empty_relay_accepted =
        aegis::crypto::derive_hop_key(
            client.private_key,
            relay.public_key,
            42,
            "",
            rejected_output
        );

    all_passed &=
        expect(
            !empty_relay_accepted,
            "empty relay ID is rejected"
        );

    all_passed &=
        expect(
            std::all_of(
                rejected_output.data(),
                rejected_output.data() + rejected_output.size(),
                [](std::uint8_t byte) { return byte == 0x5a; }
            ),
            "failed derivation preserves caller output"
        );

    if (!all_passed) {
        std::cerr << "Hop key tests: FAILED\n";
        return 1;
    }

    std::cout << "Hop key tests: PASS\n";
    return 0;
}
