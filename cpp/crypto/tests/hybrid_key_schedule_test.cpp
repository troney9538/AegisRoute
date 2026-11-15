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

    if (!all_passed) {
        std::cerr << "Hybrid key-schedule tests: FAILED\n";
        return 1;
    }

    std::cout << "Hybrid key-schedule tests: PASS\n";
    return 0;
}
