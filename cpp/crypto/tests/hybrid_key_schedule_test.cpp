#include <aegis/crypto/hybrid_key_schedule.hpp>

#include <openssl/crypto.h>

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

[[nodiscard]]
bool same_key(
    const aegis::crypto::HkdfSha256Key& first,
    const aegis::crypto::HkdfSha256Key& second
)
{
    return CRYPTO_memcmp(
        first.data(),
        second.data(),
        first.size()
    ) == 0;
}

} // namespace

int main()
{
    using namespace aegis::crypto;

    bool all_passed{true};

    X25519SharedSecret x25519{};
    MlKem768SharedSecret ml_kem{};
    HybridTranscriptHash transcript{};

    for (std::size_t index = 0; index < x25519.size(); ++index) {
        x25519.data()[index] =
            static_cast<std::uint8_t>(index + 1U);

        ml_kem.data()[index] =
            static_cast<std::uint8_t>(index + 101U);

        transcript[index] =
            static_cast<std::uint8_t>(index + 201U);
    }

    HybridTrafficKeys baseline{};

    const bool baseline_ok = derive_hybrid_traffic_keys(
        x25519, ml_kem, transcript, 42, "relay-a1", baseline
    );

    all_passed &= expect(
        baseline_ok,
        "hybrid key derivation succeeds"
    );

    if (!baseline_ok) {
        return 1;
    }

    all_passed &= expect(
        !same_key(baseline.forward_key, baseline.reverse_key),
        "forward and reverse keys differ"
    );

    HybridTrafficKeys repeated{};

    all_passed &= expect(
        derive_hybrid_traffic_keys(
            x25519, ml_kem, transcript, 42, "relay-a1", repeated
        ) &&
        same_key(baseline.forward_key, repeated.forward_key) &&
        same_key(baseline.reverse_key, repeated.reverse_key),
        "identical inputs produce identical directional keys"
    );

    X25519SharedSecret changed_x25519{};

    for (std::size_t index = 0; index < x25519.size(); ++index) {
        changed_x25519.data()[index] = x25519.data()[index];
    }

    changed_x25519.data()[0] ^= 0x01U;

    HybridTrafficKeys x25519_changed{};

    all_passed &= expect(
        derive_hybrid_traffic_keys(
            changed_x25519, ml_kem, transcript,
            42, "relay-a1", x25519_changed
        ) &&
        !same_key(
            baseline.forward_key,
            x25519_changed.forward_key
        ),
        "changing X25519 secret changes derived key"
    );

    MlKem768SharedSecret changed_ml_kem{};

    for (std::size_t index = 0; index < ml_kem.size(); ++index) {
        changed_ml_kem.data()[index] = ml_kem.data()[index];
    }

    changed_ml_kem.data()[0] ^= 0x01U;

    HybridTrafficKeys ml_kem_changed{};

    all_passed &= expect(
        derive_hybrid_traffic_keys(
            x25519, changed_ml_kem, transcript,
            42, "relay-a1", ml_kem_changed
        ) &&
        !same_key(
            baseline.forward_key,
            ml_kem_changed.forward_key
        ),
        "changing ML-KEM secret changes derived key"
    );

    auto changed_transcript = transcript;
    changed_transcript[0] ^= 0x01U;

    HybridTrafficKeys transcript_changed{};

    all_passed &= expect(
        derive_hybrid_traffic_keys(
            x25519, ml_kem, changed_transcript,
            42, "relay-a1", transcript_changed
        ) &&
        !same_key(
            baseline.forward_key,
            transcript_changed.forward_key
        ),
        "changing transcript hash changes derived key"
    );

    HybridTrafficKeys circuit_changed{};

    all_passed &= expect(
        derive_hybrid_traffic_keys(
            x25519, ml_kem, transcript,
            43, "relay-a1", circuit_changed
        ) &&
        !same_key(
            baseline.forward_key,
            circuit_changed.forward_key
        ),
        "different circuit IDs produce different keys"
    );

    HybridTrafficKeys relay_changed{};

    all_passed &= expect(
        derive_hybrid_traffic_keys(
            x25519, ml_kem, transcript,
            42, "relay-a2", relay_changed
        ) &&
        !same_key(
            baseline.forward_key,
            relay_changed.forward_key
        ),
        "different relay IDs produce different keys"
    );

    HybridTrafficKeys invalid{};

    all_passed &= expect(
        !derive_hybrid_traffic_keys(
            x25519, ml_kem, transcript,
            0, "relay-a1", invalid
        ),
        "zero circuit ID is rejected"
    );

    all_passed &= expect(
        !derive_hybrid_traffic_keys(
            x25519, ml_kem, transcript,
            42, "", invalid
        ),
        "empty relay ID is rejected"
    );

    const std::string oversized_relay_id(65536, 'x');

    all_passed &= expect(
        !derive_hybrid_traffic_keys(
            x25519, ml_kem, transcript,
            42, oversized_relay_id, invalid
        ),
        "oversized relay ID is rejected"
    );

    // Version 2 hybrid key-schedule regression checks.
    HybridTrafficKeys baseline_v2{};

    const bool baseline_v2_ok = derive_hybrid_traffic_keys_v2(
        x25519, ml_kem, transcript, 42, "relay-a1", baseline_v2
    );

    all_passed &= expect(
        baseline_v2_ok,
        "Version 2 hybrid key derivation succeeds"
    );

    if (!baseline_v2_ok) {
        return 1;
    }

    all_passed &= expect(
        !same_key(
            baseline_v2.forward_key,
            baseline_v2.reverse_key
        ),
        "Version 2 forward and reverse keys differ"
    );

    HybridTrafficKeys repeated_v2{};

    all_passed &= expect(
        derive_hybrid_traffic_keys_v2(
            x25519, ml_kem, transcript,
            42, "relay-a1", repeated_v2
        ) &&
        same_key(
            baseline_v2.forward_key,
            repeated_v2.forward_key
        ) &&
        same_key(
            baseline_v2.reverse_key,
            repeated_v2.reverse_key
        ),
        "Version 2 derivation is deterministic"
    );

    all_passed &= expect(
        !same_key(
            baseline.forward_key,
            baseline_v2.forward_key
        ) &&
        !same_key(
            baseline.reverse_key,
            baseline_v2.reverse_key
        ),
        "Version 1 and Version 2 key domains are separated"
    );

    // Independent RFC 5869 HKDF-SHA256 reference vectors.
    // Calculated using Python hashlib and hmac, not AegisRoute.
    // Inputs: deterministic test secrets, circuit 42, relay-a1.
    constexpr std::array<std::uint8_t, 32> expected_forward_v2{
        0x3e, 0x5c, 0xa2, 0x28, 0x6e, 0xae, 0x7b, 0x7a,
        0xf2, 0xef, 0xb8, 0x5c, 0xc4, 0xd1, 0xc5, 0xdd,
        0xff, 0xdc, 0x15, 0xbc, 0x67, 0x2c, 0x8a, 0x1c,
        0xda, 0x32, 0xfa, 0x94, 0xb8, 0x47, 0xe7, 0x6b
    };

    constexpr std::array<std::uint8_t, 32> expected_reverse_v2{
        0x9e, 0x95, 0x99, 0x51, 0x79, 0x12, 0xa5, 0x89,
        0x33, 0x41, 0x01, 0xc6, 0x17, 0x92, 0xdd, 0xa3,
        0x4b, 0xdb, 0xf9, 0xb9, 0x43, 0xdc, 0x00, 0x22,
        0x72, 0x30, 0x1b, 0xfb, 0xd5, 0x27, 0x60, 0xac
    };

    all_passed &= expect(
        CRYPTO_memcmp(
            baseline_v2.forward_key.data(),
            expected_forward_v2.data(),
            expected_forward_v2.size()
        ) == 0,
        "Version 2 forward key matches independent HKDF vector"
    );

    all_passed &= expect(
        CRYPTO_memcmp(
            baseline_v2.reverse_key.data(),
            expected_reverse_v2.data(),
            expected_reverse_v2.size()
        ) == 0,
        "Version 2 reverse key matches independent HKDF vector"
    );

    // Version 2 relay identifier validation.
    HybridTrafficKeys invalid_v2{};

    const auto unchanged_v2 = [&]() {
        return same_key(
            invalid_v2.forward_key,
            baseline_v2.forward_key
        ) && same_key(
            invalid_v2.reverse_key,
            baseline_v2.reverse_key
        );
    };

    const auto reset_v2 = [&]() {
        return derive_hybrid_traffic_keys_v2(
            x25519, ml_kem, transcript,
            42, "relay-a1", invalid_v2
        );
    };

    if (!reset_v2()) {
        std::cerr << "FAIL: Unable to reset Version 2 test keys\\n";
        return 1;
    }
    all_passed &= expect(
        !derive_hybrid_traffic_keys_v2(
            x25519, ml_kem, transcript,
            0, "relay-a1", invalid_v2
        ) && unchanged_v2(),
        "Version 2 rejects zero circuit ID without mutation"
    );

    if (!reset_v2()) {
        std::cerr << "FAIL: Unable to reset Version 2 test keys\\n";
        return 1;
    }
    all_passed &= expect(
        !derive_hybrid_traffic_keys_v2(
            x25519, ml_kem, transcript,
            42, "", invalid_v2
        ) && unchanged_v2(),
        "Version 2 rejects empty relay ID without mutation"
    );

    if (!reset_v2()) {
        std::cerr << "FAIL: Unable to reset Version 2 test keys\\n";
        return 1;
    }
    all_passed &= expect(
        !derive_hybrid_traffic_keys_v2(
            x25519, ml_kem, transcript,
            42, "relay a1", invalid_v2
        ) && unchanged_v2(),
        "Version 2 rejects invalid relay ID characters"
    );

    const std::string relay_id_33(33, 'x');

    if (!reset_v2()) {
        std::cerr << "FAIL: Unable to reset Version 2 test keys\\n";
        return 1;
    }
    all_passed &= expect(
        !derive_hybrid_traffic_keys_v2(
            x25519, ml_kem, transcript,
            42, relay_id_33, invalid_v2
        ) && unchanged_v2(),
        "Version 2 rejects relay IDs longer than 32 bytes"
    );

    const std::string relay_id_32(32, 'x');
    HybridTrafficKeys boundary_v2{};

    all_passed &= expect(
        derive_hybrid_traffic_keys_v2(
            x25519, ml_kem, transcript,
            42, relay_id_32, boundary_v2
        ),
        "Version 2 accepts valid 32-byte relay ID"
    );

    HybridTrafficKeys allowed_v2{};

    all_passed &= expect(
        derive_hybrid_traffic_keys_v2(
            x25519, ml_kem, transcript,
            42, "Relay_A-09", allowed_v2
        ),
        "Version 2 accepts letters, digits, hyphen and underscore"
    );

    if (!all_passed) {
        std::cerr << "Hybrid key-schedule tests: FAILED\n";
        return 1;
    }

    std::cout << "Hybrid key-schedule tests: PASS\n";
    return 0;
}
