#include <aegis/crypto/x25519.hpp>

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
        value.begin(),
        value.end(),
        [](std::uint8_t byte) {
            return byte == 0;
        }
    );
}

} // namespace

int main()
{
    bool all_passed{true};

    aegis::crypto::X25519KeyPair alice{};
    aegis::crypto::X25519KeyPair bob{};
    aegis::crypto::X25519KeyPair charlie{};

    const bool alice_generated =
        aegis::crypto::x25519_generate_key_pair(alice);

    const bool bob_generated =
        aegis::crypto::x25519_generate_key_pair(bob);

    const bool charlie_generated =
        aegis::crypto::x25519_generate_key_pair(charlie);

    all_passed &=
        expect(
            alice_generated,
            "Alice X25519 key pair generation succeeds"
        );

    all_passed &=
        expect(
            bob_generated,
            "Bob X25519 key pair generation succeeds"
        );

    all_passed &=
        expect(
            charlie_generated,
            "Charlie X25519 key pair generation succeeds"
        );

    all_passed &=
        expect(
            !is_all_zero(alice.private_key) &&
                !is_all_zero(alice.public_key),
            "Alice key material is nonzero"
        );

    all_passed &=
        expect(
            alice.public_key != bob.public_key,
            "independent key pairs have different public keys"
        );

    aegis::crypto::X25519SharedSecret alice_bob{};
    aegis::crypto::X25519SharedSecret bob_alice{};

    const bool alice_derived =
        aegis::crypto::x25519_derive_shared_secret(
            alice.private_key,
            bob.public_key,
            alice_bob
        );

    const bool bob_derived =
        aegis::crypto::x25519_derive_shared_secret(
            bob.private_key,
            alice.public_key,
            bob_alice
        );

    all_passed &=
        expect(
            alice_derived,
            "Alice derives shared secret with Bob"
        );

    all_passed &=
        expect(
            bob_derived,
            "Bob derives shared secret with Alice"
        );

    all_passed &=
        expect(
            !is_all_zero(alice_bob),
            "derived shared secret is nonzero"
        );

    all_passed &=
        expect(
            alice_bob == bob_alice,
            "both parties derive identical shared secret"
        );

    aegis::crypto::X25519SharedSecret alice_charlie{};

    const bool alice_charlie_derived =
        aegis::crypto::x25519_derive_shared_secret(
            alice.private_key,
            charlie.public_key,
            alice_charlie
        );

    all_passed &=
        expect(
            alice_charlie_derived,
            "Alice derives shared secret with Charlie"
        );

    all_passed &=
        expect(
            alice_charlie != alice_bob,
            "different peer produces different shared secret"
        );

    if (!all_passed) {
        std::cerr << "X25519 tests: FAILED\n";
        return 1;
    }

    std::cout << "X25519 tests: PASS\n";
    return 0;
}
