#include <aegis/crypto/hybrid_transcript.hpp>

#include <algorithm>
#include <cstdint>
#include <iostream>
#include <string>

int main()
{
    using namespace aegis::crypto;

    int passed = 0;

    const auto check = [&passed](
        bool condition,
        const char* description
    ) -> bool {
        if (!condition) {
            std::cerr << "FAIL: " << description << '\n';
            return false;
        }

        std::cout << "PASS: " << description << '\n';
        ++passed;
        return true;
    };

    HybridHandshakeTranscript transcript{};
    transcript.protocol_version = 1;
    transcript.circuit_id = 0x0102030405060708ULL;
    transcript.relay_id = "relay-a1";

    transcript.client_x25519_public_key.fill(0x11);
    transcript.relay_x25519_public_key.fill(0x22);
    transcript.ml_kem_public_key.fill(0x33);
    transcript.ml_kem_ciphertext.fill(0x44);

    HybridTranscriptHash reference{};

    if (!check(
            compute_hybrid_transcript_hash(transcript, reference),
            "Hash valid hybrid transcript"
        )) return 1;

    // Independently computed using Python hashlib.sha256
    // over the canonical 2395-byte transcript encoding.
    constexpr HybridTranscriptHash expected{
        0xe2, 0xeb, 0x11, 0xe3, 0x24, 0x56, 0x45, 0x07,
        0x00, 0xbc, 0xaa, 0x02, 0x07, 0x77, 0xc8, 0x39,
        0xbd, 0x0b, 0xb6, 0x13, 0x81, 0xbe, 0x3f, 0x70,
        0x7b, 0x7d, 0x50, 0x33, 0x7d, 0xb1, 0x27, 0xb3
    };

    if (!check(
            reference == expected,
            "Match independent canonical SHA-256 test vector"
        )) return 1;

    HybridTranscriptHash repeated{};

    if (!check(
            compute_hybrid_transcript_hash(transcript, repeated) &&
            repeated == reference,
            "Identical transcript produces identical hash"
        )) return 1;

    const auto expect_different = [&](
        const HybridHandshakeTranscript& changed,
        const char* description
    ) -> bool {
        HybridTranscriptHash candidate{};

        return check(
            compute_hybrid_transcript_hash(changed, candidate) &&
            candidate != reference,
            description
        );
    };

    auto changed = transcript;
    changed.circuit_id ^= 1;

    if (!expect_different(
            changed, "Circuit ID changes transcript hash"
        )) return 1;

    changed = transcript;
    changed.relay_id = "relay-b1";

    if (!expect_different(
            changed, "Relay ID changes transcript hash"
        )) return 1;

    changed = transcript;
    changed.client_x25519_public_key[0] ^= 1;

    if (!expect_different(
            changed, "Client X25519 key changes transcript hash"
        )) return 1;

    changed = transcript;
    changed.relay_x25519_public_key[0] ^= 1;

    if (!expect_different(
            changed, "Relay X25519 key changes transcript hash"
        )) return 1;

    changed = transcript;
    changed.ml_kem_public_key[0] ^= 1;

    if (!expect_different(
            changed, "ML-KEM public key changes transcript hash"
        )) return 1;

    changed = transcript;
    changed.ml_kem_ciphertext[0] ^= 1;

    if (!expect_different(
            changed, "ML-KEM ciphertext changes transcript hash"
        )) return 1;

    const auto expect_rejected = [&](
        const HybridHandshakeTranscript& invalid,
        const char* description
    ) -> bool {
        HybridTranscriptHash output{};
        output.fill(0xA5);

        const auto original = output;

        return check(
            !compute_hybrid_transcript_hash(invalid, output) &&
            output == original,
            description
        );
    };

    changed = transcript;
    changed.protocol_version = 2;

    if (!expect_rejected(
            changed, "Reject unsupported protocol version"
        )) return 1;

    changed = transcript;
    changed.circuit_id = 0;

    if (!expect_rejected(
            changed, "Reject zero circuit ID"
        )) return 1;

    changed = transcript;
    changed.relay_id = "";

    if (!expect_rejected(
            changed, "Reject empty relay ID"
        )) return 1;

    changed = transcript;
    changed.relay_id = "relay/invalid";

    if (!expect_rejected(
            changed, "Reject invalid relay ID character"
        )) return 1;

    const std::string oversized_id(33, 'a');
    changed = transcript;
    changed.relay_id = oversized_id;

    if (!expect_rejected(
            changed, "Reject relay ID exceeding 32 bytes"
        )) return 1;

    const std::string maximum_id(32, 'a');
    changed = transcript;
    changed.relay_id = maximum_id;

    HybridTranscriptHash maximum_hash{};

    if (!check(
            compute_hybrid_transcript_hash(changed, maximum_hash),
            "Accept valid 32-byte relay ID"
        )) return 1;

    // Version 2 uses a separate cryptographic transcript domain.
    auto transcript_v2 = transcript;
    transcript_v2.protocol_version = 2;

    HybridTranscriptHash reference_v2{};

    if (!check(
            compute_hybrid_transcript_hash_v2(
                transcript_v2, reference_v2
            ),
            "Hash valid Version 2 transcript"
        )) return 1;

    // Independently calculated using Python hashlib.sha256
    // over the canonical 2395-byte Version 2 encoding.
    constexpr HybridTranscriptHash expected_v2{
        0x21, 0x82, 0xd2, 0x27, 0x62, 0x45, 0xda, 0x06,
        0x8f, 0x21, 0x43, 0x14, 0x59, 0x98, 0x97, 0x80,
        0x94, 0x45, 0x1e, 0x22, 0xc9, 0xb1, 0x91, 0xb2,
        0xfc, 0x9c, 0x8d, 0xff, 0x1c, 0xb5, 0x20, 0x4e
    };

    if (!check(
            reference_v2 == expected_v2,
            "Match independent Version 2 SHA-256 test vector"
        )) return 1;

    if (!check(
            reference_v2 != reference,
            "Version 2 transcript hash differs from Version 1"
        )) return 1;

    HybridTranscriptHash repeated_v2{};

    if (!check(
            compute_hybrid_transcript_hash_v2(
                transcript_v2, repeated_v2
            ) &&
            repeated_v2 == reference_v2,
            "Version 2 transcript hash is deterministic"
        )) return 1;

    HybridTranscriptHash rejected_v2{};
    rejected_v2.fill(0xA5);
    const auto original_v2 = rejected_v2;

    if (!check(
            !compute_hybrid_transcript_hash_v2(
                transcript, rejected_v2
            ) &&
            rejected_v2 == original_v2,
            "Version 2 rejects Version 1 transcript without mutation"
        )) return 1;

    HybridTranscriptHash rejected_v1{};
    rejected_v1.fill(0xA5);
    const auto original_v1 = rejected_v1;

    if (!check(
            !compute_hybrid_transcript_hash(
                transcript_v2, rejected_v1
            ) &&
            rejected_v1 == original_v1,
            "Version 1 rejects Version 2 transcript without mutation"
        )) return 1;

    std::cout << "All " << passed
              << " hybrid transcript checks passed.\n";

    return 0;
}
