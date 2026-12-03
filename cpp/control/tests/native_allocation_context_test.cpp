#include "native_boundary_mutual_fixture.hpp"
#include <aegis/control/native_boundary_records.hpp>
#include <aegis/control/native_boundary_relay_proof.hpp>
#include <openssl/rand.h>
#include <aegis/crypto/x25519.hpp>
#include <aegis/crypto/ml_kem_768.hpp>
#include <aegis/control/native_boundary_handshake_state.hpp>
#include <aegis/control/native_boundary_confirmation.hpp>
#include <aegis/control/native_boundary_key_schedule.hpp>
#include <aegis/control/native_terminal_replay.hpp>
#include <aegis/control/native_terminal_admission.hpp>
#include <aegis/control/native_terminal_initiator_binding.hpp>
#include <aegis/control/native_terminal_peer_proof.hpp>
#include <aegis/control/native_boundary_peer_proof.hpp>
#include <aegis/control/native_boundary_challenge.hpp>
#include <aegis/control/native_terminal_wire.hpp>
#include <aegis/control/native_terminal_authorization.hpp>
#include "../../client/src/native_admission_encoder.hpp"
#include <aegis/control/native_allocation_context.hpp>
#include <aegis/control/native_handshake_wire.hpp>
#include <aegis/control/native_initiator_binding.hpp>
#include <aegis/control/native_initiator_wire.hpp>
#include <aegis/control/native_admission_envelope.hpp>
#include <aegis/control/native_trust_resolver.hpp>
#include <aegis/control/native_signed_trust.hpp>
#include <aegis/control/native_trust_wire.hpp>
#include <aegis/control/native_allocation_wire.hpp>
#include <aegis/control/native_allocation_registry.hpp>

#include <cstdlib>
#include <iostream>
#include <filesystem>
#include <limits>
#include <unistd.h>

using namespace aegis::control;
using namespace aegis::crypto;

int main()
{
    unsigned passed = 0;
    unsigned failed = 0;

    const auto check = [&](bool ok, const char* name) {
        if (ok) {
            ++passed;
            std::cout << "PASS: " << name << '\n';
        } else {
            ++failed;
            std::cerr << "FAIL: " << name << '\n';
        }
    };

    Ed25519KeyPair allocation_ed{};
    MlDsa65KeyPair allocation_pq{};
    Ed25519KeyPair grant_ed{};
    MlDsa65KeyPair grant_pq{};

    if (!ed25519_generate_key_pair(allocation_ed) ||
        !ml_dsa_65_generate_key_pair(allocation_pq) ||
        !ed25519_generate_key_pair(grant_ed) ||
        !ml_dsa_65_generate_key_pair(grant_pq)) {
        return EXIT_FAILURE;
    }

    check(true, "Independent hybrid signing keys");

    constexpr std::uint64_t now = 1000;

    ExtensionGrantV1 binding{};

    binding.issuer_key_id = "controller-test";
    binding.circuit_id = 41001;
    binding.direction = ExtensionGrantDirection::outbound;
    binding.inventory_generation = 7;
    binding.relay_id = "D3";
    binding.relay_instance_id = "D3-instance";
    binding.next_relay_id = "B3";
    binding.next_relay_instance_id = "B3-instance";
    binding.next_address = "10.250.2.13";
    binding.next_port = 7000;
    binding.expires_at_unix_seconds = now + 60;

    NativeRelayTrustContext trusted{};

    trusted.issuer_key_id = "controller-test";
    trusted.relay_id = "D3";
    trusted.relay_instance_id = "D3-instance";
    trusted.inventory_generation = 7;

    trusted.allocation_issuer_keys.ed25519 =
        allocation_ed.public_key;

    trusted.allocation_issuer_keys.ml_dsa_65 =
        allocation_pq.public_key;

    trusted.grant_issuer_keys.ed25519 =
        grant_ed.public_key;

    trusted.grant_issuer_keys.ml_dsa_65 =
        grant_pq.public_key;

    SignedNativeAllocationContext signed_context{};

    if (!sign_native_allocation_context(
            binding,
            allocation_ed.private_key,
            allocation_pq.private_key,
            signed_context)) {
        return EXIT_FAILURE;
    }

    const auto verified =
        VerifiedNativeAllocationContext::verify(
            signed_context, trusted, now);

    check(verified.has_value(),
          "Independent allocation authorization verified");

    if (!verified) {
        return EXIT_FAILURE;
    }

    SignedExtensionGrantV1 grant{};
    grant.grant = binding;
    grant.grant.expires_at_unix_seconds = now + 15;

    if (!sign_extension_grant_v1(
            grant.grant,
            grant_ed.private_key,
            grant_pq.private_key,
            grant.signature)) {
        return EXIT_FAILURE;
    }

    check(verified->authorize(grant, 41001, now),
          "Matching extension grant authorized");

    check(!verified->authorize(grant, 41002, now),
          "Wrong incoming circuit rejected");

    check(!verified->authorize(grant, 41001, now + 15),
          "Expired grant rejected");

    check(!verified->authorize(grant, 41001, now + 60),
          "Expired allocation rejected");

    auto altered = signed_context;
    altered.signature.ed25519[0] ^= 1;

    check(!VerifiedNativeAllocationContext::verify(
              altered, trusted, now),
          "Tampered allocation Ed25519 rejected");

    altered = signed_context;
    altered.signature.ml_dsa_65[0] ^= 1;

    check(!VerifiedNativeAllocationContext::verify(
              altered, trusted, now),
          "Tampered allocation ML-DSA rejected");

    altered = signed_context;
    altered.expected_binding.next_address =
        "10.250.2.99";

    check(!VerifiedNativeAllocationContext::verify(
              altered, trusted, now),
          "Tampered allocation endpoint rejected");

    auto wrong_trust = trusted;
    wrong_trust.relay_id = "A1";

    check(!VerifiedNativeAllocationContext::verify(
              signed_context, wrong_trust, now),
          "Wrong local relay rejected");

    wrong_trust = trusted;
    wrong_trust.relay_instance_id = "replacement";

    check(!VerifiedNativeAllocationContext::verify(
              signed_context, wrong_trust, now),
          "Wrong local instance rejected");

    wrong_trust = trusted;
    wrong_trust.inventory_generation = 8;

    check(!VerifiedNativeAllocationContext::verify(
              signed_context, wrong_trust, now),
          "Wrong inventory generation rejected");

    wrong_trust = trusted;
    wrong_trust.issuer_key_id = "unknown-issuer";

    check(!VerifiedNativeAllocationContext::verify(
              signed_context, wrong_trust, now),
          "Wrong issuer identity rejected");

    wrong_trust = trusted;
    wrong_trust.allocation_issuer_keys =
        trusted.grant_issuer_keys;

    check(!VerifiedNativeAllocationContext::verify(
              signed_context, wrong_trust, now),
          "Wrong allocation signing keys rejected");

    SignedNativeAllocationContext substituted{};
    substituted.expected_binding = grant.grant;
    substituted.signature = grant.signature;

    wrong_trust = trusted;
    wrong_trust.allocation_issuer_keys =
        trusted.grant_issuer_keys;

    check(!VerifiedNativeAllocationContext::verify(
              substituted, wrong_trust, now),
          "Extension grant cannot authorize itself");

    auto wrong_grant = grant;
    wrong_grant.grant.direction =
        ExtensionGrantDirection::return_path;

    if (!sign_extension_grant_v1(
            wrong_grant.grant,
            grant_ed.private_key,
            grant_pq.private_key,
            wrong_grant.signature)) {
        return EXIT_FAILURE;
    }

    check(!verified->authorize(wrong_grant, 41001, now),
          "Validly signed wrong-direction grant rejected");

    wrong_grant = grant;
    wrong_grant.grant.next_relay_instance_id =
        "replacement";

    if (!sign_extension_grant_v1(
            wrong_grant.grant,
            grant_ed.private_key,
            grant_pq.private_key,
            wrong_grant.signature)) {
        return EXIT_FAILURE;
    }

    check(!verified->authorize(wrong_grant, 41001, now),
          "Validly signed wrong-instance grant rejected");

    wrong_grant = grant;
    wrong_grant.grant.next_address = "10.250.2.99";

    if (!sign_extension_grant_v1(
            wrong_grant.grant,
            grant_ed.private_key,
            grant_pq.private_key,
            wrong_grant.signature)) {
        return EXIT_FAILURE;
    }

    check(!verified->authorize(wrong_grant, 41001, now),
          "Validly signed wrong-endpoint grant rejected");

    check(!VerifiedNativeAllocationContext::verify(
              signed_context, trusted, now + 60),
          "Expired allocation context rejected");


    std::vector<std::uint8_t> wire{};

    check(
        encode_signed_native_allocation(
            signed_context, wire),
        "Allocation wire encoding");

    SignedNativeAllocationContext decoded{};

    check(
        decode_signed_native_allocation(
            wire, decoded),
        "Allocation wire decoding");

    const auto received =
        verify_native_allocation_wire(
            wire, trusted, now);

    check(
        received.has_value(),
        "Received allocation hybrid signatures verified");

    check(
        received &&
        received->authorize(grant, 41001, now),
        "Received allocation authorizes matching grant");

    std::vector<std::uint8_t> reencoded{};

    check(
        encode_signed_native_allocation(
            decoded, reencoded) &&
        reencoded == wire,
        "Canonical wire round trip");

    auto damaged = wire;
    damaged[0] ^= 1;

    check(
        !verify_native_allocation_wire(
            damaged, trusted, now),
        "Incorrect allocation message type rejected");

    damaged = wire;
    damaged[4] = 2;

    check(
        !verify_native_allocation_wire(
            damaged, trusted, now),
        "Unsupported allocation version rejected");

    damaged = wire;
    damaged.pop_back();

    check(
        !verify_native_allocation_wire(
            damaged, trusted, now),
        "Truncated allocation rejected");

    damaged = wire;
    damaged.push_back(0);

    check(
        !verify_native_allocation_wire(
            damaged, trusted, now),
        "Trailing bytes rejected");

    damaged = wire;
    damaged.back() ^= 1;

    check(
        !verify_native_allocation_wire(
            damaged, trusted, now),
        "Corrupted wire signature rejected");

    damaged.assign(
        max_native_allocation_wire_size + 1, 0);

    check(
        !verify_native_allocation_wire(
            damaged, trusted, now),
        "Oversized allocation rejected");

    check(
        !verify_native_allocation_wire(
            std::span<const std::uint8_t>{},
            trusted, now),
        "Empty allocation rejected");

    std::vector<std::uint8_t> grant_wire{};

    check(
        encode_signed_extension_grant_v1(
            grant, grant_wire),
        "Extension grant wire encoded");

    check(
        !verify_native_allocation_wire(
            grant_wire, trusted, now),
        "Raw grant rejected as allocation message");

    std::vector<std::uint8_t> substituted_wire(
        native_allocation_wire_magic.begin(),
        native_allocation_wire_magic.end());

    substituted_wire.insert(
        substituted_wire.end(),
        grant_wire.begin(), grant_wire.end());

    auto substitution_trust = trusted;

    substitution_trust.allocation_issuer_keys =
        trusted.grant_issuer_keys;

    check(
        !verify_native_allocation_wire(
            substituted_wire, substitution_trust, now),
        "Relabeled grant fails allocation signature verification");

    check(
        !verify_native_allocation_wire(
            wire, trusted, now + 60),
        "Expired wire allocation rejected");

    auto stale_trust = trusted;
    ++stale_trust.inventory_generation;

    check(
        !verify_native_allocation_wire(
            wire, stale_trust, now),
        "Stale wire allocation rejected");


    NativeAllocationRegistry registry{2};

    using Acceptance = NativeAllocationAcceptance;

    check(
        !registry.authorize_extension(
            grant, 41001, trusted, now),
        "Missing allocation fails closed");

    check(
        registry.accept(
            grant_wire, trusted, now) ==
                Acceptance::invalid_authorization,
        "Grant cannot populate allocation registry");

    check(
        registry.size() == 0,
        "Rejected allocation leaves registry unchanged");

    check(
        registry.accept(
            wire, trusted, now) ==
                Acceptance::accepted,
        "Authenticated allocation retained");

    check(
        registry.size() == 1,
        "Exactly one allocation retained");

    check(
        registry.authorize_extension(
            grant, 41001, trusted, now),
        "Stored allocation authorizes matching grant");

    check(
        registry.accept(
            wire, trusted, now) ==
                Acceptance::duplicate_circuit,
        "Duplicate allocation replay rejected");

    check(
        !registry.authorize_extension(
            grant, 41002, trusted, now),
        "Cross-circuit grant rejected");

    auto replacement_binding = binding;

    replacement_binding.next_address =
        "10.250.2.99";

    SignedNativeAllocationContext replacement{};

    if (!sign_native_allocation_context(
            replacement_binding,
            allocation_ed.private_key,
            allocation_pq.private_key,
            replacement)) {
        return EXIT_FAILURE;
    }

    std::vector<std::uint8_t> replacement_wire{};

    if (!encode_signed_native_allocation(
            replacement, replacement_wire)) {
        return EXIT_FAILURE;
    }

    check(
        registry.accept(
            replacement_wire, trusted, now) ==
                Acceptance::duplicate_circuit,
        "Validly signed replacement cannot overwrite circuit");

    check(
        registry.authorize_extension(
            grant, 41001, trusted, now),
        "Original authorization remains unchanged");

    auto changed_trust = trusted;
    ++changed_trust.inventory_generation;

    check(
        !registry.authorize_extension(
            grant, 41001, changed_trust, now),
        "Changed inventory prevents new extension");

    changed_trust = trusted;
    changed_trust.relay_instance_id = "replacement";

    check(
        !registry.authorize_extension(
            grant, 41001, changed_trust, now),
        "Changed local instance prevents extension");

    changed_trust = trusted;
    changed_trust.grant_issuer_keys =
        trusted.allocation_issuer_keys;

    check(
        !registry.authorize_extension(
            grant, 41001, changed_trust, now),
        "Changed grant issuer keys prevent extension");

    check(
        !registry.authorize_extension(
            grant, 41001, trusted, now + 15),
        "Expired extension grant rejected");

    check(
        !registry.authorize_extension(
            grant, 41001, trusted, now + 60),
        "Expired allocation prevents extension");

    auto second_binding = binding;
    second_binding.circuit_id = 41002;
    second_binding.direction =
        ExtensionGrantDirection::return_path;

    SignedNativeAllocationContext second_context{};

    if (!sign_native_allocation_context(
            second_binding,
            allocation_ed.private_key,
            allocation_pq.private_key,
            second_context)) {
        return EXIT_FAILURE;
    }

    std::vector<std::uint8_t> second_wire{};

    if (!encode_signed_native_allocation(
            second_context, second_wire)) {
        return EXIT_FAILURE;
    }

    check(
        registry.accept(
            second_wire, trusted, now) ==
                Acceptance::accepted,
        "Independent return allocation retained");

    SignedExtensionGrantV1 second_grant{};
    second_grant.grant = second_binding;
    second_grant.grant.expires_at_unix_seconds =
        now + 15;

    if (!sign_extension_grant_v1(
            second_grant.grant,
            grant_ed.private_key,
            grant_pq.private_key,
            second_grant.signature)) {
        return EXIT_FAILURE;
    }

    check(
        registry.authorize_extension(
            second_grant, 41002, trusted, now),
        "Independent return grant authorized");

    check(
        !registry.authorize_extension(
            second_grant, 41001, trusted, now),
        "Return grant cannot authorize forward circuit");

    auto third_binding = binding;
    third_binding.circuit_id = 41003;

    SignedNativeAllocationContext third_context{};

    if (!sign_native_allocation_context(
            third_binding,
            allocation_ed.private_key,
            allocation_pq.private_key,
            third_context)) {
        return EXIT_FAILURE;
    }

    std::vector<std::uint8_t> third_wire{};

    if (!encode_signed_native_allocation(
            third_context, third_wire)) {
        return EXIT_FAILURE;
    }

    check(
        registry.accept(
            third_wire, trusted, now) ==
                Acceptance::capacity_exhausted,
        "Registry capacity enforced");

    check(
        registry.retire(41001),
        "Circuit authorization retired");

    check(
        !registry.authorize_extension(
            grant, 41001, trusted, now),
        "Retired circuit fails closed");

    check(
        registry.accept(
            wire, trusted, now) ==
                Acceptance::duplicate_circuit,
        "Retired circuit cannot be replayed");

    check(
        !registry.retire(41001),
        "Repeated retirement rejected");

    check(
        registry.authorize_extension(
            second_grant, 41002, trusted, now),
        "Forward retirement preserves return authorization");

    check(
        registry.size() == 2,
        "Replay tombstones retained");

    // Admission tests use a separate registry so they
    // cannot alter existing extension test state.
    NativeAllocationRegistry admission_registry{};

    check(
        !admission_registry.admission_binding(
            41001, trusted, now),
        "Admission without retained allocation rejected");

    check(
        admission_registry.accept(
            grant_wire, trusted, now) ==
            NativeAllocationAcceptance::invalid_authorization,
        "Grant alone cannot establish admission");

    check(
        !admission_registry.admission_binding(
            41001, trusted, now),
        "Rejected grant leaves admission unavailable");

    check(
        admission_registry.accept(
            wire, trusted, now) ==
            NativeAllocationAcceptance::accepted,
        "Independent signed allocation accepted for admission");

    const auto admitted =
        admission_registry.admission_binding(
            41001, trusted, now);

    check(
        admitted.has_value(),
        "Verified allocation available for circuit admission");

    check(
        admitted &&
        admitted->circuit_id == 41001 &&
        admitted->relay_id == binding.relay_id &&
        admitted->next_relay_id == binding.next_relay_id &&
        admitted->next_address == binding.next_address &&
        admitted->direction == binding.direction,
        "Admission retains independently signed routing context");

    check(
        !admission_registry.admission_binding(
            99999, trusted, now),
        "Unknown circuit admission rejected");

    check(
        !admission_registry.admission_binding(
            0, trusted, now),
        "Zero circuit admission rejected");

    check(
        !admission_registry.admission_binding(
            41001, trusted, 0),
        "Invalid admission clock rejected");

    auto admission_trust = trusted;
    admission_trust.inventory_generation++;

    check(
        !admission_registry.admission_binding(
            41001, admission_trust, now),
        "Stale inventory admission rejected");

    admission_trust = trusted;
    admission_trust.relay_instance_id += "-replacement";

    check(
        !admission_registry.admission_binding(
            41001, admission_trust, now),
        "Wrong relay instance admission rejected");

    admission_trust = trusted;
    admission_trust.relay_id += "-wrong";

    check(
        !admission_registry.admission_binding(
            41001, admission_trust, now),
        "Wrong relay identity admission rejected");

    admission_trust = trusted;
    admission_trust.issuer_key_id += "-wrong";

    check(
        !admission_registry.admission_binding(
            41001, admission_trust, now),
        "Wrong allocation issuer admission rejected");

    check(
        !admission_registry.admission_binding(
            41001, trusted, now + 60),
        "Expired setup admission rejected");

    check(
        admission_registry.accept(
            second_wire, trusted, now) ==
            NativeAllocationAcceptance::accepted,
        "Independent return admission accepted");

    const auto admitted_return =
        admission_registry.admission_binding(
            41002, trusted, now);

    check(
        admitted_return &&
        admitted_return->direction ==
            ExtensionGrantDirection::return_path,
        "Return admission preserves independent direction");

    check(
        admission_registry.retire(41001),
        "Forward admission retired");

    check(
        !admission_registry.admission_binding(
            41001, trusted, now),
        "Retired forward admission rejected");

    check(
        admission_registry.admission_binding(
            41002, trusted, now).has_value(),
        "Forward retirement preserves return admission");

    check(
        admission_registry.accept(
            wire, trusted, now) ==
            NativeAllocationAcceptance::duplicate_circuit,
        "Retired admission cannot be replayed");

    NativeAllocationRegistry handshake_registry{};

    check(
        !handshake_registry.claim_handshake(
            41001, trusted, now),
        "Handshake without allocation rejected");

    check(
        !handshake_registry.handshake_claimed(41001),
        "Unknown circuit has no handshake claim");

    check(
        handshake_registry.accept(
            wire, trusted, now) ==
            NativeAllocationAcceptance::accepted,
        "Forward handshake allocation accepted");

    check(
        !handshake_registry.handshake_claimed(41001),
        "Allocation does not automatically claim handshake");

    auto handshake_trust = trusted;
    handshake_trust.inventory_generation++;

    check(
        !handshake_registry.claim_handshake(
            41001, handshake_trust, now),
        "Stale inventory handshake rejected");

    check(
        !handshake_registry.handshake_claimed(41001),
        "Invalid handshake does not consume claim");

    check(
        !handshake_registry.claim_handshake(
            41001, trusted, now + 60),
        "Expired handshake authorization rejected");

    const auto handshake_binding =
        handshake_registry.claim_handshake(
            41001, trusted, now);

    check(
        handshake_binding.has_value(),
        "First authorized handshake claim accepted");

    check(
        handshake_registry.handshake_claimed(41001),
        "Handshake claim retained");

    check(
        !handshake_registry.claim_handshake(
            41001, trusted, now),
        "Repeated handshake claim rejected");

    check(
        handshake_registry.admission_binding(
            41001, trusted, now).has_value(),
        "Handshake claim preserves extension context");

    check(
        handshake_registry.accept(
            second_wire, trusted, now) ==
            NativeAllocationAcceptance::accepted,
        "Independent return handshake allocation accepted");

    const auto return_handshake =
        handshake_registry.claim_handshake(
            41002, trusted, now);

    check(
        return_handshake &&
        return_handshake->direction ==
            ExtensionGrantDirection::return_path,
        "Independent return handshake claim accepted");

    check(
        handshake_registry.retire(41001),
        "Claimed forward allocation retired");

    check(
        !handshake_registry.handshake_claimed(41001),
        "Retired forward handshake unavailable");

    check(
        handshake_registry.handshake_claimed(41002),
        "Forward retirement preserves return handshake");

    check(
        !handshake_registry.claim_handshake(
            41001, trusted, now),
        "Retired handshake cannot be reclaimed");

    check(
        handshake_registry.accept(
            wire, trusted, now) ==
            NativeAllocationAcceptance::duplicate_circuit,
        "Retired handshake allocation cannot be replayed");

    NativeAllocationRegistry rotation_registry{};

    check(
        rotation_registry.accept(
            wire, trusted, now) ==
            NativeAllocationAcceptance::accepted,
        "Allocation retained before Trust rotation");

    auto rotated_trust = trusted;

    rotated_trust.allocation_issuer_keys =
        trusted.grant_issuer_keys;

    check(
        !rotation_registry.admission_binding(
            41001, rotated_trust, now),
        "Changed allocation issuer keys reject admission");

    check(
        !rotation_registry.claim_handshake(
            41001, rotated_trust, now),
        "Changed allocation issuer keys reject handshake");

    check(
        !rotation_registry.handshake_claimed(41001),
        "Rejected Trust validation does not claim handshake");

    check(
        rotation_registry.admission_binding(
            41001, trusted, now).has_value(),
        "Rejected Trust context does not rewrite allocation");

    check(
        rotation_registry.claim_handshake(
            41001, trusted, now).has_value(),
        "Valid retained Trust context permits handshake");








    // Independent initiator credentials.
    Ed25519KeyPair peer_ed{};
    MlDsa65KeyPair peer_pq{};

    if (!ed25519_generate_key_pair(peer_ed) ||
        !ml_dsa_65_generate_key_pair(peer_pq)) {
        return EXIT_FAILURE;
    }

    HybridPublicKeys peer_keys{};
    peer_keys.ed25519 = peer_ed.public_key;
    peer_keys.ml_dsa_65 = peer_pq.public_key;

    NativeHandshakeEnvelope handshake{};
    handshake.request = {1, 2, 3, 4, 5};

    check(
        sign_native_peer_proof(
            binding,
            handshake.request,
            peer_ed.private_key,
            peer_pq.private_key,
            handshake.signature),
        "Initiator hybrid proof signed");

    std::vector<std::uint8_t> handshake_wire{};

    check(
        encode_native_handshake(
            handshake, handshake_wire),
        "Native handshake encoded");

    NativeHandshakeEnvelope received_handshake{};

    check(
        verify_native_handshake(
            handshake_wire,
            binding,
            peer_keys,
            now,
            received_handshake),
        "Authenticated handshake wire accepted");

    check(
        received_handshake.request ==
            handshake.request,
        "Authenticated request preserved");

    std::vector<std::uint8_t> handshake_roundtrip{};

    check(
        encode_native_handshake(
            received_handshake,
            handshake_roundtrip) &&
        handshake_roundtrip == handshake_wire,
        "Canonical handshake round trip");

    check(
        !verify_native_handshake(
            handshake_wire,
            binding,
            trusted.grant_issuer_keys,
            now,
            received_handshake),
        "Untrusted initiator rejected");

    auto changed_peer = peer_keys;
    changed_peer.ed25519 =
        trusted.grant_issuer_keys.ed25519;

    check(
        !verify_native_handshake(
            handshake_wire,
            binding,
            changed_peer,
            now,
            received_handshake),
        "Incorrect classical peer key rejected");

    changed_peer = peer_keys;
    changed_peer.ml_dsa_65 =
        trusted.grant_issuer_keys.ml_dsa_65;

    check(
        !verify_native_handshake(
            handshake_wire,
            binding,
            changed_peer,
            now,
            received_handshake),
        "Incorrect post-quantum peer key rejected");

    auto wrong_binding = binding;
    ++wrong_binding.circuit_id;

    check(
        !verify_native_handshake(
            handshake_wire,
            wrong_binding,
            peer_keys,
            now,
            received_handshake),
        "Cross-circuit initiator proof rejected");

    wrong_binding = binding;
    wrong_binding.direction =
        ExtensionGrantDirection::return_path;

    check(
        !verify_native_handshake(
            handshake_wire,
            wrong_binding,
            peer_keys,
            now,
            received_handshake),
        "Cross-direction initiator proof rejected");

    wrong_binding = binding;
    ++wrong_binding.inventory_generation;

    check(
        !verify_native_handshake(
            handshake_wire,
            wrong_binding,
            peer_keys,
            now,
            received_handshake),
        "Cross-generation proof rejected");

    wrong_binding = binding;
    wrong_binding.relay_instance_id += "-replacement";

    check(
        !verify_native_handshake(
            handshake_wire,
            wrong_binding,
            peer_keys,
            now,
            received_handshake),
        "Cross-instance proof rejected");

    check(
        !verify_native_handshake(
            handshake_wire,
            binding,
            peer_keys,
            now + 60,
            received_handshake),
        "Expired initiator proof rejected");

    check(
        !verify_native_handshake(
            handshake_wire,
            binding,
            peer_keys,
            0,
            received_handshake),
        "Invalid clock rejected");

    auto broken_handshake = handshake_wire;

    broken_handshake[9] ^= 1;

    check(
        !verify_native_handshake(
            broken_handshake,
            binding,
            peer_keys,
            now,
            received_handshake),
        "Modified handshake request rejected");

    broken_handshake = handshake_wire;

    broken_handshake[
        9 + handshake.request.size()] ^= 1;

    check(
        !verify_native_handshake(
            broken_handshake,
            binding,
            peer_keys,
            now,
            received_handshake),
        "Modified Ed25519 signature rejected");

    broken_handshake = handshake_wire;
    broken_handshake.back() ^= 1;

    check(
        !verify_native_handshake(
            broken_handshake,
            binding,
            peer_keys,
            now,
            received_handshake),
        "Modified ML-DSA signature rejected");

    broken_handshake = handshake_wire;
    broken_handshake.pop_back();

    check(
        !decode_native_handshake(
            broken_handshake, received_handshake),
        "Truncated handshake rejected");

    broken_handshake = handshake_wire;
    broken_handshake.push_back(0);

    check(
        !decode_native_handshake(
            broken_handshake, received_handshake),
        "Trailing handshake bytes rejected");

    broken_handshake = handshake_wire;
    broken_handshake[4] = 2;

    check(
        !decode_native_handshake(
            broken_handshake, received_handshake),
        "Unknown handshake version rejected");

    broken_handshake = handshake_wire;
    broken_handshake[5] = 255;

    check(
        !decode_native_handshake(
            broken_handshake, received_handshake),
        "Invalid handshake length rejected");

    check(
        !decode_native_handshake(
            std::span<const std::uint8_t>{},
            received_handshake),
        "Empty handshake rejected");

    NativeHandshakeEnvelope oversized{};

    oversized.request.resize(
        max_native_handshake_request_size + 1);

    std::vector<std::uint8_t> rejected_wire{};

    check(
        !encode_native_handshake(
            oversized, rejected_wire),
        "Oversized handshake rejected");

    oversized.request.clear();

    check(
        !encode_native_handshake(
            oversized, rejected_wire),
        "Empty request encoding rejected");

    check(
        received_handshake.request ==
            handshake.request,
        "Rejected input does not replace verified output");


    NativeInitiatorBinding initiator_binding{};
    initiator_binding.allocation = binding;
    initiator_binding.initiator_id = "test-initiator";
    initiator_binding.initiator_keys = peer_keys;

    Ed25519KeyPair binding_issuer_ed{};
    MlDsa65KeyPair binding_issuer_pq{};

    if (!ed25519_generate_key_pair(binding_issuer_ed) ||
        !ml_dsa_65_generate_key_pair(binding_issuer_pq)) {
        return EXIT_FAILURE;
    }

    check(
        sign_native_initiator_binding(
            initiator_binding,
            binding_issuer_ed.private_key,
            binding_issuer_pq.private_key),
        "Initiator binding test signature created");

    // Separate test trust context. These are synthetic
    // credentials, not production Trust configuration.
    auto initiator_test_trust = trusted;
    initiator_test_trust.allocation_issuer_keys.ed25519 =
        binding_issuer_ed.public_key;

    initiator_test_trust.allocation_issuer_keys.ml_dsa_65 =
        binding_issuer_pq.public_key;

    const auto verify_initiator =
        [&](const NativeInitiatorBinding& candidate) {
            return verify_native_initiator_binding(
                candidate,
                binding,
                initiator_test_trust,
                "test-initiator",
                peer_keys,
                now);
        };

    check(
        verify_initiator(initiator_binding),
        "Authorized initiator binding accepted");


    auto self_authorized = initiator_binding;

    check(
        sign_native_initiator_binding(
            self_authorized,
            peer_ed.private_key,
            peer_pq.private_key),
        "Initiator self-authorization attempt signed");

    check(
        !verify_initiator(self_authorized),
        "Initiator cannot authorize its own allocation");

    auto different_peer_trust = peer_keys;
    different_peer_trust.ed25519 =
        binding_issuer_ed.public_key;

    check(
        !verify_native_initiator_binding(
            initiator_binding,
            binding,
            initiator_test_trust,
            "test-initiator",
            different_peer_trust,
            now),
        "Changed trusted initiator credentials rejected");

    auto altered_initiator = initiator_binding;
    altered_initiator.initiator_id = "other-initiator";

    check(
        !verify_initiator(altered_initiator),
        "Different initiator identity rejected");

    altered_initiator = initiator_binding;
    altered_initiator.initiator_keys.ed25519[0] ^= 1;

    check(
        !verify_initiator(altered_initiator),
        "Substituted initiator classical key rejected");

    altered_initiator = initiator_binding;
    altered_initiator.initiator_keys.ml_dsa_65[0] ^= 1;

    check(
        !verify_initiator(altered_initiator),
        "Substituted initiator PQ key rejected");

    altered_initiator = initiator_binding;
    ++altered_initiator.allocation.circuit_id;

    check(
        !verify_initiator(altered_initiator),
        "Initiator binding cross-circuit substitution rejected");

    altered_initiator = initiator_binding;
    ++altered_initiator.allocation.inventory_generation;

    check(
        !verify_initiator(altered_initiator),
        "Initiator binding cross-generation substitution rejected");

    altered_initiator = initiator_binding;
    altered_initiator.allocation.direction =
        ExtensionGrantDirection::return_path;

    check(
        !verify_initiator(altered_initiator),
        "Initiator binding direction substitution rejected");

    altered_initiator = initiator_binding;
    altered_initiator.allocation.relay_instance_id += "-other";

    check(
        !verify_initiator(altered_initiator),
        "Initiator binding instance substitution rejected");

    altered_initiator = initiator_binding;
    altered_initiator.signature.ed25519[0] ^= 1;

    check(
        !verify_initiator(altered_initiator),
        "Tampered initiator binding classical signature rejected");

    altered_initiator = initiator_binding;
    altered_initiator.signature.ml_dsa_65[0] ^= 1;

    check(
        !verify_initiator(altered_initiator),
        "Tampered initiator binding PQ signature rejected");

    check(
        !verify_native_initiator_binding(
            initiator_binding,
            binding,
            initiator_test_trust,
            "test-initiator",
            peer_keys,
            now + 60),
        "Expired initiator binding rejected");

    check(
        !verify_native_initiator_binding(
            initiator_binding,
            binding,
            initiator_test_trust,
            "test-initiator",
            peer_keys,
            0),
        "Invalid initiator authorization clock rejected");

    auto wrong_issuer_trust = initiator_test_trust;
    wrong_issuer_trust.allocation_issuer_keys.ed25519[0] ^= 1;

    check(
        !verify_native_initiator_binding(
            initiator_binding,
            binding,
            wrong_issuer_trust,
            "test-initiator",
            peer_keys,
            now),
        "Incorrect allocation issuer rejected");

    altered_initiator = initiator_binding;
    altered_initiator.initiator_id.clear();

    std::vector<std::uint8_t> initiator_bytes{};

    check(
        !encode_native_initiator_binding(
            altered_initiator, initiator_bytes),
        "Empty initiator identity rejected");

    altered_initiator.initiator_id.assign(129, 'x');

    check(
        !encode_native_initiator_binding(
            altered_initiator, initiator_bytes),
        "Oversized initiator identity rejected");

    altered_initiator.initiator_id = "invalid identity";

    check(
        !encode_native_initiator_binding(
            altered_initiator, initiator_bytes),
        "Invalid initiator identity characters rejected");


    std::vector<std::uint8_t> initiator_wire{};

    check(
        encode_native_initiator_wire(
            initiator_binding, initiator_wire),
        "Initiator authorization wire encoded");

    NativeInitiatorBinding decoded_initiator{};

    check(
        decode_native_initiator_wire(
            initiator_wire, decoded_initiator),
        "Initiator authorization wire decoded");

    check(
        verify_initiator(decoded_initiator),
        "Decoded initiator authorization verified");

    std::vector<std::uint8_t> initiator_roundtrip{};

    check(
        encode_native_initiator_wire(
            decoded_initiator, initiator_roundtrip) &&
        initiator_roundtrip == initiator_wire,
        "Canonical initiator wire round trip");

    auto malformed_initiator_wire = initiator_wire;
    malformed_initiator_wire[0] ^= 1;

    check(
        !decode_native_initiator_wire(
            malformed_initiator_wire, decoded_initiator),
        "Incorrect initiator message type rejected");

    malformed_initiator_wire = initiator_wire;
    malformed_initiator_wire[4] = 2;

    check(
        !decode_native_initiator_wire(
            malformed_initiator_wire, decoded_initiator),
        "Unknown initiator wire version rejected");

    malformed_initiator_wire = initiator_wire;
    malformed_initiator_wire.pop_back();

    check(
        !decode_native_initiator_wire(
            malformed_initiator_wire, decoded_initiator),
        "Truncated initiator wire rejected");

    malformed_initiator_wire = initiator_wire;
    malformed_initiator_wire.push_back(0);

    check(
        !decode_native_initiator_wire(
            malformed_initiator_wire, decoded_initiator),
        "Trailing initiator wire bytes rejected");

    malformed_initiator_wire = initiator_wire;
    malformed_initiator_wire[5] = 255;

    check(
        !decode_native_initiator_wire(
            malformed_initiator_wire, decoded_initiator),
        "Invalid initiator allocation length rejected");

    check(
        !decode_native_initiator_wire(
            {}, decoded_initiator),
        "Empty initiator wire rejected");

    check(
        verify_initiator(decoded_initiator),
        "Malformed wire preserves previously decoded binding");

    malformed_initiator_wire = initiator_wire;
    malformed_initiator_wire.back() ^= 1;

    check(
        decode_native_initiator_wire(
            malformed_initiator_wire, decoded_initiator) &&
        !verify_initiator(decoded_initiator),
        "Wire key substitution fails authorization");

    SignedNativeAllocationContext wrong_domain_carrier{};

    wrong_domain_carrier.expected_binding =
        initiator_binding.allocation;

    wrong_domain_carrier.signature =
        initiator_binding.signature;

    check(
        !VerifiedNativeAllocationContext::verify(
            wrong_domain_carrier,
            initiator_test_trust,
            now),
        "Initiator signature cannot authorize allocation context");


    SignedNativeAllocationContext envelope_context{};
    envelope_context.expected_binding = binding;

    check(
        sign_native_allocation_context(
            binding,
            binding_issuer_ed.private_key,
            binding_issuer_pq.private_key,
            envelope_context),
        "Envelope allocation independently signed");

    NativeAdmissionEnvelope envelope{};

    check(
        encode_signed_native_allocation(
            envelope_context, envelope.allocation),
        "Envelope allocation encoded");

    check(
        encode_native_initiator_wire(
            initiator_binding, envelope.initiator),
        "Envelope initiator encoded");

    envelope.handshake = handshake_wire;

    const auto verify_envelope =
        [&](const NativeAdmissionEnvelope& candidate) {
            return verify_native_admission(
                candidate,
                initiator_test_trust,
                "test-initiator",
                peer_keys,
                binding.circuit_id,
                now);
        };

    check(
        verify_envelope(envelope),
        "Complete independently authenticated admission accepted");

    std::vector<std::uint8_t> envelope_wire{};

    check(
        encode_native_admission(envelope, envelope_wire),
        "Combined admission encoded");

    NativeAdmissionEnvelope decoded_envelope{};

    check(
        decode_native_admission(
            envelope_wire, decoded_envelope) &&
        verify_envelope(decoded_envelope),
        "Combined admission decoded and authenticated");


    // Exercise the actual client encoder using independently
    // generated Controller and initiator credentials.

    const auto encode_client_admission =
        [&](std::string_view relay,
            std::uint64_t circuit,
            std::string_view identity,
            std::uint64_t clock,
            std::span<const std::uint8_t> request,
            const Ed25519PrivateKey& ed,
            const MlDsa65PrivateKey& pq,
            std::vector<std::uint8_t>& output) {
            return aegis::client::build_native_admission(
                envelope_context,
                initiator_binding,
                initiator_test_trust,
                identity,
                peer_keys,
                relay,
                circuit,
                request,
                ed,
                pq,
                clock,
                output);
        };

    std::vector<std::uint8_t> client_wire{};

    const auto encode_valid_client =
        [&](std::vector<std::uint8_t>& output) {
            return encode_client_admission(
                binding.relay_id,
                binding.circuit_id,
                "test-initiator",
                now,
                handshake.request,
                peer_ed.private_key,
                peer_pq.private_key,
                output);
        };

    check(
        encode_valid_client(client_wire),
        "Client encoder constructs signed native admission");

    NativeAdmissionEnvelope client_decoded{};

    check(
        decode_native_admission(client_wire, client_decoded) &&
        verify_envelope(client_decoded),
        "Client admission independently authenticated");

    NativeHandshakeEnvelope client_handshake{};

    check(
        decode_native_handshake(
            client_decoded.handshake, client_handshake) &&
        client_handshake.request == handshake.request,
        "Client preserves original handshake transcript");

    const auto original_client_wire = client_wire;

    check(
        !encode_client_admission(
            "wrong-relay",
            binding.circuit_id,
            "test-initiator",
            now,
            handshake.request,
            peer_ed.private_key,
            peer_pq.private_key,
            client_wire),
        "Client rejects incorrect relay identity");

    check(
        !encode_client_admission(
            binding.relay_id,
            binding.circuit_id + 1,
            "test-initiator",
            now,
            handshake.request,
            peer_ed.private_key,
            peer_pq.private_key,
            client_wire),
        "Client rejects incorrect circuit identifier");

    check(
        !encode_client_admission(
            binding.relay_id,
            binding.circuit_id,
            "wrong-initiator",
            now,
            handshake.request,
            peer_ed.private_key,
            peer_pq.private_key,
            client_wire),
        "Client rejects unauthorized initiator");

    check(
        !encode_client_admission(
            binding.relay_id,
            binding.circuit_id,
            "test-initiator",
            now + 60,
            handshake.request,
            peer_ed.private_key,
            peer_pq.private_key,
            client_wire),
        "Client rejects expired allocation");

    check(
        !encode_client_admission(
            binding.relay_id,
            binding.circuit_id,
            "test-initiator",
            now,
            handshake.request,
            allocation_ed.private_key,
            peer_pq.private_key,
            client_wire),
        "Client rejects incorrect Ed25519 identity key");

    check(
        !encode_client_admission(
            binding.relay_id,
            binding.circuit_id,
            "test-initiator",
            now,
            handshake.request,
            peer_ed.private_key,
            allocation_pq.private_key,
            client_wire),
        "Client rejects incorrect ML-DSA identity key");

    check(
        !encode_client_admission(
            binding.relay_id,
            binding.circuit_id,
            "test-initiator",
            now,
            {},
            peer_ed.private_key,
            peer_pq.private_key,
            client_wire),
        "Client rejects empty handshake");

    const std::vector<std::uint8_t> oversized_client_request(
        max_native_handshake_request_size + 1, 0);

    check(
        !encode_client_admission(
            binding.relay_id,
            binding.circuit_id,
            "test-initiator",
            now,
            oversized_client_request,
            peer_ed.private_key,
            peer_pq.private_key,
            client_wire),
        "Client rejects oversized handshake");

    check(
        client_wire == original_client_wire,
        "Rejected client encoding preserves previous output");


    // Terminal authorization uses a separate signing domain.
    // These boundary identities are synthetic test fixtures,
    // not operational routes or permanent relay roles.

    NativeTerminalBinding terminal{};

    terminal.issuer_key_id = binding.issuer_key_id;
    terminal.circuit_id = binding.circuit_id;
    terminal.direction = ExtensionGrantDirection::outbound;
    terminal.inventory_generation = binding.inventory_generation;
    terminal.relay_id = binding.relay_id;
    terminal.relay_instance_id = binding.relay_instance_id;

    terminal.boundary = NativeBoundary::exit;
    terminal.boundary_id = "TEST-EXIT";
    terminal.boundary_instance_id = "TEST-EXIT-INSTANCE";
    terminal.boundary_address = "192.0.2.10";
    terminal.boundary_port = 7000;
    terminal.expires_at_unix_seconds = now + 30;

    NativeTerminalTrustContext terminal_trust{};
    terminal_trust.relay = trusted;
    terminal_trust.boundary = NativeBoundary::exit;
    terminal_trust.boundary_id = "TEST-EXIT";
    terminal_trust.boundary_instance_id = "TEST-EXIT-INSTANCE";
    terminal_trust.boundary_address = "192.0.2.10";
    terminal_trust.boundary_port = 7000;

    SignedNativeTerminalAuthorization terminal_auth{};

    check(
        sign_native_terminal_authorization(
            terminal,
            allocation_ed.private_key,
            allocation_pq.private_key,
            terminal_auth),
        "Independent terminal authorization signed");

    const auto verify_terminal =
        [&](const SignedNativeTerminalAuthorization& candidate) {
            return verify_native_terminal_authorization(
                candidate,
                terminal_trust,
                terminal.circuit_id,
                terminal.direction,
                now);
        };

    check(
        verify_terminal(terminal_auth),
        "Authorized outbound terminal accepted");

    auto changed_terminal = terminal_auth;

    changed_terminal.binding.boundary_address = "192.0.2.11";

    check(
        !verify_terminal(changed_terminal),
        "Modified terminal endpoint rejected");

    changed_terminal = terminal_auth;
    changed_terminal.binding.boundary_instance_id = "WRONG";

    check(
        !verify_terminal(changed_terminal),
        "Modified boundary instance rejected");

    changed_terminal = terminal_auth;
    changed_terminal.binding.relay_instance_id = "WRONG";

    check(
        !verify_terminal(changed_terminal),
        "Modified terminal relay instance rejected");

    changed_terminal = terminal_auth;
    changed_terminal.binding.inventory_generation++;

    check(
        !verify_terminal(changed_terminal),
        "Modified terminal generation rejected");

    changed_terminal = terminal_auth;
    changed_terminal.binding.circuit_id++;

    check(
        !verify_terminal(changed_terminal),
        "Cross-circuit terminal authorization rejected");

    check(
        !verify_native_terminal_authorization(
            terminal_auth,
            terminal_trust,
            terminal.circuit_id,
            terminal.direction,
            now + 30),
        "Expired terminal authorization rejected");

    auto wrong_boundary = terminal;
    wrong_boundary.boundary = NativeBoundary::edge;

    std::vector<std::uint8_t> terminal_bytes{};

    check(
        !encode_native_terminal_binding(
            wrong_boundary, terminal_bytes),
        "Outbound authorization cannot terminate at Edge");

    auto return_terminal = terminal;
    return_terminal.direction =
        ExtensionGrantDirection::return_path;
    return_terminal.boundary = NativeBoundary::edge;
    return_terminal.circuit_id++;
    return_terminal.boundary_id = "TEST-EDGE";
    return_terminal.boundary_instance_id = "TEST-EDGE-INSTANCE";
    return_terminal.boundary_address = "2001:db8::10";

    SignedNativeTerminalAuthorization return_terminal_auth{};

    check(
        sign_native_terminal_authorization(
            return_terminal,
            allocation_ed.private_key,
            allocation_pq.private_key,
            return_terminal_auth),
        "Independent IPv6 return terminal signed");

    auto return_terminal_trust = terminal_trust;
    return_terminal_trust.boundary = NativeBoundary::edge;
    return_terminal_trust.boundary_id = "TEST-EDGE";
    return_terminal_trust.boundary_instance_id =
        "TEST-EDGE-INSTANCE";
    return_terminal_trust.boundary_address = "2001:db8::10";

    check(
        verify_native_terminal_authorization(
            return_terminal_auth,
            return_terminal_trust,
            return_terminal.circuit_id,
            return_terminal.direction,
            now),
        "Independent return terminal accepted");

    check(
        !verify_terminal(return_terminal_auth),
        "Return terminal cannot authorize outbound circuit");


    // Integrated mutual hybrid authentication.
    // All identities are independently generated test keys.

    {
        decltype(allocation_ed) relay_identity_ed{};
        decltype(allocation_pq) relay_identity_pq{};

        decltype(allocation_ed) boundary_identity_ed{};
        decltype(allocation_pq) boundary_identity_pq{};

        decltype(allocation_ed) incorrect_identity_ed{};
        decltype(allocation_pq) incorrect_identity_pq{};

        const bool identities_ready =
            ed25519_generate_key_pair(relay_identity_ed) &&
            ml_dsa_65_generate_key_pair(relay_identity_pq) &&
            ed25519_generate_key_pair(boundary_identity_ed) &&
            ml_dsa_65_generate_key_pair(boundary_identity_pq) &&
            ed25519_generate_key_pair(incorrect_identity_ed) &&
            ml_dsa_65_generate_key_pair(incorrect_identity_pq);

        check(
            identities_ready,
            "Generate independent mutual authentication identities");

        if (identities_ready) {

            NativeBoundaryPeerParameters parameters{};

            parameters.handshake.authorization =
                terminal_auth;

            parameters.handshake.trusted =
                terminal_trust;

            parameters.handshake.circuit_id =
                terminal.circuit_id;

            parameters.handshake.direction =
                terminal.direction;

            parameters.handshake.boundary_keys.ed25519 =
                boundary_identity_ed.public_key;

            parameters.handshake.boundary_keys.ml_dsa_65 =
                boundary_identity_pq.public_key;

            parameters.relay_keys.ed25519 =
                relay_identity_ed.public_key;

            parameters.relay_keys.ml_dsa_65 =
                relay_identity_pq.public_key;

            const auto exercise = [&](
                int family,
                const NativeBoundaryPeerParameters& config,
                bool wrong_relay,
                bool wrong_boundary,
                bool expected,
                const char* description)
            {
                try {
                    aegis::control::test::
                        exercise_native_boundary_mutual_authentication(
                            family,
                            config,

                            wrong_relay
                                ? incorrect_identity_ed.private_key
                                : relay_identity_ed.private_key,

                            wrong_relay
                                ? incorrect_identity_pq.private_key
                                : relay_identity_pq.private_key,

                            wrong_boundary
                                ? incorrect_identity_ed.private_key
                                : boundary_identity_ed.private_key,

                            wrong_boundary
                                ? incorrect_identity_pq.private_key
                                : boundary_identity_pq.private_key,

                            now,
                            expected);

                    check(true, description);

                } catch (const std::exception& error) {

                    std::cerr
                        << "MUTUAL AUTHENTICATION FAILURE: "
                        << error.what()
                        << '\n';

                    check(false, description);
                }
            };

            exercise(
                AF_INET,
                parameters,
                false, false, true,
                "IPv4 outbound mutual hybrid authentication "
                "and negotiated encrypted records");

            exercise(
                AF_INET6,
                parameters,
                false, false, true,
                "IPv6 outbound mutual hybrid authentication "
                "and negotiated encrypted records");

            auto return_parameters = parameters;

            return_parameters.handshake.authorization =
                return_terminal_auth;

            return_parameters.handshake.trusted =
                return_terminal_trust;

            return_parameters.handshake.circuit_id =
                return_terminal.circuit_id;

            return_parameters.handshake.direction =
                return_terminal.direction;

            exercise(
                AF_INET,
                return_parameters,
                false, false, true,
                "IPv4 return-path authorization "
                "mutual hybrid authentication");

            exercise(
                AF_INET6,
                return_parameters,
                false, false, true,
                "IPv6 return-path authorization "
                "mutual hybrid authentication");

            for (const int family : {AF_INET, AF_INET6}) {

                exercise(
                    family,
                    parameters,
                    true, false, false,
                    "Reject incorrect relay signing identity");

                exercise(
                    family,
                    parameters,
                    false, true, false,
                    "Reject incorrect boundary signing identity");

                auto wrong_relay_pin = parameters;

                wrong_relay_pin.relay_keys.ed25519 =
                    incorrect_identity_ed.public_key;

                exercise(
                    family,
                    wrong_relay_pin,
                    false, false, false,
                    "Reject incorrect pinned relay Ed25519 key");

                auto wrong_boundary_pin = parameters;

                wrong_boundary_pin.handshake
                    .boundary_keys.ml_dsa_65 =
                    incorrect_identity_pq.public_key;

                exercise(
                    family,
                    wrong_boundary_pin,
                    false, false, false,
                    "Reject incorrect pinned boundary ML-DSA key");

                auto modified_authorization = parameters;

                modified_authorization.handshake
                    .authorization.binding
                    .expires_at_unix_seconds++;

                exercise(
                    family,
                    modified_authorization,
                    false, false, false,
                    "Reject modified signed terminal authorization");

                auto wrong_circuit = parameters;

                wrong_circuit.handshake.circuit_id++;

                exercise(
                    family,
                    wrong_circuit,
                    false, false, false,
                    "Reject cross-circuit mutual authentication");
            }
        }
    }


    auto wrong_terminal_signer = terminal_auth;

    check(
        sign_native_terminal_authorization(
            terminal,
            peer_ed.private_key,
            peer_pq.private_key,
            wrong_terminal_signer) &&
        !verify_terminal(wrong_terminal_signer),
        "Initiator cannot self-authorize terminal egress");

    auto invalid_terminal = terminal;
    invalid_terminal.boundary_address = "not-an-address";

    check(
        !encode_native_terminal_binding(
            invalid_terminal, terminal_bytes),
        "Invalid terminal address rejected");


    std::vector<std::uint8_t> terminal_wire{};

    check(
        encode_native_terminal_wire(
            terminal_auth, terminal_wire),
        "Terminal wire encoded");

    SignedNativeTerminalAuthorization decoded_terminal{};

    check(
        decode_native_terminal_wire(
            terminal_wire, decoded_terminal),
        "Terminal wire decoded");

    check(
        verify_terminal(decoded_terminal),
        "Decoded terminal signature authenticated");

    std::vector<std::uint8_t> terminal_roundtrip{};

    check(
        encode_native_terminal_wire(
            decoded_terminal, terminal_roundtrip) &&
        terminal_roundtrip == terminal_wire,
        "Canonical terminal wire round trip");

    check(
        verify_native_terminal_wire(
            terminal_wire,
            terminal_trust,
            terminal.circuit_id,
            terminal.direction,
            now,
            decoded_terminal),
        "Complete terminal wire authenticated");

    auto bad_terminal_wire = terminal_wire;
    bad_terminal_wire[0] ^= 1;

    check(
        !decode_native_terminal_wire(
            bad_terminal_wire, decoded_terminal),
        "Wrong terminal wire type rejected");

    bad_terminal_wire = terminal_wire;
    bad_terminal_wire[4]++;

    check(
        !decode_native_terminal_wire(
            bad_terminal_wire, decoded_terminal),
        "Unknown terminal wire version rejected");

    bad_terminal_wire = terminal_wire;
    bad_terminal_wire.pop_back();

    check(
        !decode_native_terminal_wire(
            bad_terminal_wire, decoded_terminal),
        "Truncated terminal wire rejected");

    bad_terminal_wire = terminal_wire;
    bad_terminal_wire.push_back(0);

    check(
        !decode_native_terminal_wire(
            bad_terminal_wire, decoded_terminal),
        "Trailing terminal bytes rejected");

    bad_terminal_wire = terminal_wire;
    bad_terminal_wire.back() ^= 1;

    check(
        !verify_native_terminal_wire(
            bad_terminal_wire,
            terminal_trust,
            terminal.circuit_id,
            terminal.direction,
            now,
            decoded_terminal),
        "Corrupted terminal signature rejected");

    check(
        !decode_native_terminal_wire(
            {}, decoded_terminal),
        "Empty terminal wire rejected");

    const std::vector<std::uint8_t> oversized_terminal(
        max_native_terminal_wire_size + 1, 0);

    check(
        !decode_native_terminal_wire(
            oversized_terminal, decoded_terminal),
        "Oversized terminal wire rejected");

    check(
        verify_terminal(decoded_terminal),
        "Rejected terminal wire preserves verified output");

    std::vector<std::uint8_t> return_terminal_wire{};

    check(
        encode_native_terminal_wire(
            return_terminal_auth, return_terminal_wire) &&
        verify_native_terminal_wire(
            return_terminal_wire,
            return_terminal_trust,
            return_terminal.circuit_id,
            return_terminal.direction,
            now,
            decoded_terminal),
        "Independent IPv6 return terminal wire authenticated");

    check(
        !verify_native_terminal_wire(
            return_terminal_wire,
            terminal_trust,
            terminal.circuit_id,
            terminal.direction,
            now,
            decoded_terminal),
        "Return terminal wire cannot authorize outbound circuit");


    aegis::crypto::HybridSignature terminal_peer_proof{};

    check(
        sign_native_terminal_peer_proof(
            terminal_auth.binding,
            "test-initiator",
            handshake.request,
            peer_ed.private_key,
            peer_pq.private_key,
            terminal_peer_proof),
        "Terminal initiator proof signed");

    const auto verify_terminal_peer =
        [&](const SignedNativeTerminalAuthorization& auth,
            std::string_view identity,
            const aegis::crypto::HybridPublicKeys& keys,
            std::span<const std::uint8_t> request,
            const aegis::crypto::HybridSignature& proof,
            std::uint64_t clock) {
            return verify_native_terminal_peer_proof(
                auth,
                terminal_trust,
                terminal.circuit_id,
                terminal.direction,
                identity,
                keys,
                request,
                proof,
                clock);
        };

    check(
        verify_terminal_peer(
            terminal_auth,
            "test-initiator",
            peer_keys,
            handshake.request,
            terminal_peer_proof,
            now),
        "Terminal initiator proof authenticated");

    check(
        !verify_terminal_peer(
            terminal_auth,
            "wrong-initiator",
            peer_keys,
            handshake.request,
            terminal_peer_proof,
            now),
        "Terminal proof rejects wrong initiator identity");

    check(
        !verify_terminal_peer(
            terminal_auth,
            "test-initiator",
            terminal_trust.relay.allocation_issuer_keys,
            handshake.request,
            terminal_peer_proof,
            now),
        "Terminal proof rejects incorrect peer keys");

    auto changed_terminal_request = handshake.request;
    changed_terminal_request[0] ^= 1;

    check(
        !verify_terminal_peer(
            terminal_auth,
            "test-initiator",
            peer_keys,
            changed_terminal_request,
            terminal_peer_proof,
            now),
        "Modified terminal handshake rejected");

    check(
        !verify_terminal_peer(
            terminal_auth,
            "test-initiator",
            peer_keys,
            handshake.request,
            terminal_peer_proof,
            now + 30),
        "Expired terminal peer proof rejected");

    check(
        !verify_terminal_peer(
            return_terminal_auth,
            "test-initiator",
            peer_keys,
            handshake.request,
            terminal_peer_proof,
            now),
        "Terminal proof cannot cross circuit directions");

    check(
        !verify_terminal_peer(
            terminal_auth,
            "test-initiator",
            peer_keys,
            {},
            terminal_peer_proof,
            now),
        "Empty terminal handshake rejected");

    auto second_terminal_binding = terminal_auth.binding;
    ++second_terminal_binding.circuit_id;

    SignedNativeTerminalAuthorization second_terminal_auth{};

    check(
        sign_native_terminal_authorization(
            second_terminal_binding,
            allocation_ed.private_key,
            allocation_pq.private_key,
            second_terminal_auth),
        "Second terminal authorization signed");

    check(
        !verify_native_terminal_peer_proof(
            second_terminal_auth,
            terminal_trust,
            second_terminal_binding.circuit_id,
            second_terminal_binding.direction,
            "test-initiator",
            peer_keys,
            handshake.request,
            terminal_peer_proof,
            now),
        "Terminal peer proof cannot cross circuit identifiers");

    aegis::crypto::HybridSignature return_peer_proof{};

    check(
        sign_native_terminal_peer_proof(
            return_terminal_auth.binding,
            "test-initiator",
            handshake.request,
            peer_ed.private_key,
            peer_pq.private_key,
            return_peer_proof),
        "Independent return initiator proof signed");

    check(
        verify_native_terminal_peer_proof(
            return_terminal_auth,
            return_terminal_trust,
            return_terminal.circuit_id,
            return_terminal.direction,
            "test-initiator",
            peer_keys,
            handshake.request,
            return_peer_proof,
            now),
        "Independent return initiator proof authenticated");


    NativeTerminalInitiatorBinding terminal_owner{};

    terminal_owner.terminal = terminal_auth.binding;
    terminal_owner.initiator_id = "test-initiator";
    terminal_owner.initiator_keys = peer_keys;

    check(
        sign_native_terminal_initiator_binding(
            terminal_owner,
            allocation_ed.private_key,
            allocation_pq.private_key),
        "Controller signs terminal initiator ownership");

    const auto verify_owner =
        [&](const NativeTerminalInitiatorBinding& owner) {
            return verify_native_terminal_initiator_binding(
                owner,
                terminal_auth,
                terminal_trust,
                terminal.circuit_id,
                terminal.direction,
                "test-initiator",
                peer_keys,
                now);
        };

    check(
        verify_owner(terminal_owner),
        "Controller terminal ownership authenticated");

    check(
        verify_bound_terminal_handshake(
            terminal_owner,
            terminal_auth,
            terminal_trust,
            terminal.circuit_id,
            terminal.direction,
            "test-initiator",
            peer_keys,
            handshake.request,
            terminal_peer_proof,
            now),
        "Terminal ownership and peer possession authenticated");

    auto bad_terminal_owner = terminal_owner;
    bad_terminal_owner.initiator_id = "different-initiator";

    check(
        !verify_owner(bad_terminal_owner),
        "Terminal ownership identity substitution rejected");

    bad_terminal_owner = terminal_owner;
    bad_terminal_owner.initiator_keys.ed25519[0] ^= 1;

    check(
        !verify_owner(bad_terminal_owner),
        "Terminal ownership classical key substitution rejected");

    bad_terminal_owner = terminal_owner;
    bad_terminal_owner.initiator_keys.ml_dsa_65[0] ^= 1;

    check(
        !verify_owner(bad_terminal_owner),
        "Terminal ownership PQ key substitution rejected");

    bad_terminal_owner = terminal_owner;
    ++bad_terminal_owner.terminal.circuit_id;

    check(
        !verify_owner(bad_terminal_owner),
        "Terminal ownership cross-circuit substitution rejected");

    bad_terminal_owner = terminal_owner;
    ++bad_terminal_owner.terminal.inventory_generation;

    check(
        !verify_owner(bad_terminal_owner),
        "Terminal ownership generation substitution rejected");

    bad_terminal_owner = terminal_owner;
    bad_terminal_owner.terminal.boundary_instance_id =
        "different-boundary-instance";

    check(
        !verify_owner(bad_terminal_owner),
        "Terminal ownership boundary substitution rejected");

    bad_terminal_owner = terminal_owner;

    check(
        sign_native_terminal_initiator_binding(
            bad_terminal_owner,
            peer_ed.private_key,
            peer_pq.private_key),
        "Terminal self-authorization attempt signed");

    check(
        !verify_owner(bad_terminal_owner),
        "Initiator cannot authorize its own terminal ownership");

    check(
        !verify_bound_terminal_handshake(
            terminal_owner,
            terminal_auth,
            terminal_trust,
            terminal.circuit_id,
            terminal.direction,
            "test-initiator",
            peer_keys,
            changed_terminal_request,
            terminal_peer_proof,
            now),
        "Valid terminal ownership cannot authorize modified handshake");

    check(
        !verify_native_terminal_initiator_binding(
            terminal_owner,
            terminal_auth,
            terminal_trust,
            terminal.circuit_id,
            terminal.direction,
            "test-initiator",
            peer_keys,
            now + 30),
        "Expired terminal ownership rejected");

    NativeTerminalInitiatorBinding return_owner{};

    return_owner.terminal = return_terminal_auth.binding;
    return_owner.initiator_id = "test-initiator";
    return_owner.initiator_keys = peer_keys;

    check(
        sign_native_terminal_initiator_binding(
            return_owner,
            allocation_ed.private_key,
            allocation_pq.private_key),
        "Independent return terminal ownership signed");

    check(
        verify_bound_terminal_handshake(
            return_owner,
            return_terminal_auth,
            return_terminal_trust,
            return_terminal.circuit_id,
            return_terminal.direction,
            "test-initiator",
            peer_keys,
            handshake.request,
            return_peer_proof,
            now),
        "Independent return ownership and possession authenticated");

    check(
        !verify_owner(return_owner),
        "Return ownership cannot authorize outbound terminal");


    NativeTerminalAdmission terminal_admission{};

    terminal_admission.authorization = terminal_auth;
    terminal_admission.ownership = terminal_owner;
    terminal_admission.handshake.request = handshake.request;
    terminal_admission.handshake.signature = terminal_peer_proof;

    std::vector<std::uint8_t> terminal_admission_wire{};

    check(
        encode_native_terminal_admission(
            terminal_admission, terminal_admission_wire),
        "Combined terminal admission encoded");

    NativeTerminalAdmission decoded_terminal_admission{};

    check(
        decode_native_terminal_admission(
            terminal_admission_wire,
            decoded_terminal_admission),
        "Combined terminal admission decoded");

    std::vector<std::uint8_t> terminal_admission_roundtrip{};

    check(
        encode_native_terminal_admission(
            decoded_terminal_admission,
            terminal_admission_roundtrip) &&
        terminal_admission_roundtrip == terminal_admission_wire,
        "Terminal admission canonical round trip");

    const auto verify_terminal_wire_admission =
        [&](const std::vector<std::uint8_t>& bytes,
            std::uint64_t clock) {
            return verify_native_terminal_admission(
                bytes,
                terminal_trust,
                terminal.circuit_id,
                terminal.direction,
                "test-initiator",
                peer_keys,
                clock,
                decoded_terminal_admission);
        };

    check(
        verify_terminal_wire_admission(
            terminal_admission_wire, now),
        "Combined terminal admission authenticated");

    auto malformed_terminal_wire = terminal_admission_wire;
    malformed_terminal_wire[0] ^= 1;

    check(
        !verify_terminal_wire_admission(
            malformed_terminal_wire, now),
        "Incorrect terminal admission magic rejected");

    malformed_terminal_wire = terminal_admission_wire;
    malformed_terminal_wire.pop_back();

    check(
        !verify_terminal_wire_admission(
            malformed_terminal_wire, now),
        "Truncated terminal admission rejected");

    malformed_terminal_wire = terminal_admission_wire;
    malformed_terminal_wire.push_back(0);

    check(
        !verify_terminal_wire_admission(
            malformed_terminal_wire, now),
        "Trailing terminal admission bytes rejected");

    malformed_terminal_wire = terminal_admission_wire;
    malformed_terminal_wire[5] = 0xff;

    check(
        !verify_terminal_wire_admission(
            malformed_terminal_wire, now),
        "Oversized terminal admission field rejected");

    malformed_terminal_wire = terminal_admission_wire;
    malformed_terminal_wire.back() ^= 1;

    check(
        !verify_terminal_wire_admission(
            malformed_terminal_wire, now),
        "Modified terminal peer signature rejected");

    check(
        !verify_terminal_wire_admission(
            terminal_admission_wire, now + 30),
        "Expired combined terminal admission rejected");

    auto mismatched_terminal_admission = terminal_admission;
    mismatched_terminal_admission.ownership = return_owner;

    std::vector<std::uint8_t> rejected_terminal_wire{};

    check(
        !encode_native_terminal_admission(
            mismatched_terminal_admission,
            rejected_terminal_wire),
        "Mismatched terminal ownership cannot be encoded");

    NativeAdmissionEnvelope rejected_intermediate{};

    check(
        !decode_native_admission(
            terminal_admission_wire,
            rejected_intermediate),
        "Terminal admission rejected by intermediate decoder");

    NativeTerminalAdmission independent_return_admission{};

    independent_return_admission.authorization =
        return_terminal_auth;

    independent_return_admission.ownership = return_owner;

    independent_return_admission.handshake.request =
        handshake.request;

    independent_return_admission.handshake.signature =
        return_peer_proof;

    std::vector<std::uint8_t> return_admission_wire{};

    check(
        encode_native_terminal_admission(
            independent_return_admission,
            return_admission_wire),
        "Independent return admission encoded");

    check(
        verify_native_terminal_admission(
            return_admission_wire,
            return_terminal_trust,
            return_terminal.circuit_id,
            return_terminal.direction,
            "test-initiator",
            peer_keys,
            now,
            decoded_terminal_admission),
        "Independent return admission authenticated");

    check(
        !verify_terminal_wire_admission(
            return_admission_wire, now),
        "Return admission cannot authorize outbound circuit");

    std::vector<std::uint8_t> oversized_terminal_wire(
        max_native_terminal_admission_size + 1, 0);

    check(
        !decode_native_terminal_admission(
            oversized_terminal_wire,
            decoded_terminal_admission),
        "Oversized terminal admission rejected");

    auto bad_envelope = envelope;
    bad_envelope.allocation.back() ^= 1;

    check(
        !verify_envelope(bad_envelope),
        "Corrupted envelope allocation rejected");

    bad_envelope = envelope;
    bad_envelope.initiator.back() ^= 1;

    check(
        !verify_envelope(bad_envelope),
        "Corrupted envelope initiator rejected");

    bad_envelope = envelope;
    bad_envelope.handshake.back() ^= 1;

    check(
        !verify_envelope(bad_envelope),
        "Corrupted envelope handshake rejected");

    check(
        !verify_native_admission(
            envelope,
            initiator_test_trust,
            "test-initiator",
            peer_keys,
            binding.circuit_id + 1,
            now),
        "Combined admission cross-circuit replay rejected");

    check(
        !verify_native_admission(
            envelope,
            initiator_test_trust,
            "test-initiator",
            peer_keys,
            binding.circuit_id,
            now + 60),
        "Expired combined admission rejected");

    auto bad_envelope_wire = envelope_wire;
    bad_envelope_wire.pop_back();

    check(
        !decode_native_admission(
            bad_envelope_wire, decoded_envelope),
        "Truncated combined admission rejected");

    bad_envelope_wire = envelope_wire;
    bad_envelope_wire.push_back(0);

    check(
        !decode_native_admission(
            bad_envelope_wire, decoded_envelope),
        "Trailing combined admission bytes rejected");

    bad_envelope_wire = envelope_wire;
    bad_envelope_wire[4] = 2;

    check(
        !decode_native_admission(
            bad_envelope_wire, decoded_envelope),
        "Unknown combined admission version rejected");

    check(
        verify_envelope(decoded_envelope),
        "Rejected envelope preserves verified output");


    check(
        max_native_admission_size ==
            aegis::protocol::max_payload_size,
        "Admission limit matches actual cell transport");

    check(
        envelope_wire.size() <=
            aegis::protocol::max_payload_size,
        "Authenticated admission fits one protocol cell");

    auto oversized_envelope = envelope;

    oversized_envelope.handshake.resize(
        max_native_admission_size, 0);

    auto preserved_wire = envelope_wire;

    check(
        !encode_native_admission(
            oversized_envelope, preserved_wire),
        "Envelope exceeding cell payload rejected");

    check(
        preserved_wire == envelope_wire,
        "Oversized encoding preserves previous output");

    auto oversized_wire = envelope_wire;

    oversized_wire.resize(
        max_native_admission_size + 1, 0);

    check(
        !decode_native_admission(
            oversized_wire, decoded_envelope),
        "Oversized network admission rejected");

    check(
        verify_envelope(decoded_envelope),
        "Oversized input preserves verified admission");



    aegis::crypto::Ed25519KeyPair resolver_authority_ed{};
    aegis::crypto::MlDsa65KeyPair resolver_authority_pq{};

    check(
        aegis::crypto::ed25519_generate_key_pair(
            resolver_authority_ed) &&
        aegis::crypto::ml_dsa_65_generate_key_pair(
            resolver_authority_pq),
        "Resolver test authority generated");

    aegis::crypto::HybridPublicKeys resolver_authority{};

    resolver_authority.ed25519 =
        resolver_authority_ed.public_key;

    resolver_authority.ml_dsa_65 =
        resolver_authority_pq.public_key;

    NativeTrustResolver native_trust{
        resolver_authority};

    const auto install_resolver_snapshot =
        [&](const NativeRelayTrustContext& trust,
            const NativeTrustResolver::Credentials& records,
            std::uint64_t sequence,
            std::uint64_t expiry,
            std::uint64_t current_time) {

            SignedNativeTrustSnapshot candidate{};
            candidate.trust = trust;
            candidate.credentials = records;
            candidate.sequence = sequence;
            candidate.issued_at = current_time;
            candidate.expires_at = expiry;

            return sign_native_trust_snapshot(
                candidate,
                resolver_authority_ed.private_key,
                resolver_authority_pq.private_key) &&
                install_signed_native_trust(
                    native_trust,
                    candidate,
                    resolver_authority,
                    initiator_test_trust.relay_id,
                    initiator_test_trust.relay_instance_id,
                    initiator_test_trust.inventory_generation,
                    current_time);
        };



    NativeInitiatorCredential native_credential{};
    native_credential.identity = "test-initiator";
    native_credential.keys = peer_keys;
    native_credential.inventory_generation =
        initiator_test_trust.inventory_generation;
    native_credential.expires_at = now + 30;
    native_credential.revoked = false;
    native_credential.circuit_initiation_allowed = true;

    NativeTrustResolver::Credentials credentials{};
    credentials.emplace(
        native_credential.identity,
        native_credential);

    check(
        !native_trust.resolve("test-initiator", now),
        "Uninitialized native Trust fails closed");

    check(
        install_resolver_snapshot(
            initiator_test_trust,
            credentials, 1, now + 60, now),
        "Native Trust snapshot installed");

    auto resolved =
        native_trust.resolve("test-initiator", now);

    check(
        resolved.has_value(),
        "Authorized native initiator resolved");

    check(
        resolved &&
        resolved->initiator_keys.ed25519 ==
            peer_keys.ed25519 &&
        resolved->initiator_keys.ml_dsa_65 ==
            peer_keys.ml_dsa_65,
        "Native Trust supplies independent public keys");

    check(
        resolved &&
        verify_native_admission(
            envelope,
            resolved->relay_trust,
            resolved->initiator_id,
            resolved->initiator_keys,
            binding.circuit_id,
            now),
        "Resolved Trust credentials authenticate admission");

    check(
        !native_trust.resolve("unknown-initiator", now),
        "Unknown native initiator rejected");

    check(
        !native_trust.resolve("test-initiator", 0),
        "Invalid Trust lookup clock rejected");

    check(
        !native_trust.resolve("test-initiator", now + 30),
        "Expired initiator credential rejected");

    check(
        !native_trust.resolve("test-initiator", now + 60),
        "Expired Trust snapshot rejected");

    check(
        !install_resolver_snapshot(
            initiator_test_trust,
            credentials, 1, now + 60, now),
        "Replayed Trust snapshot rejected");

    auto wrong_generation = credentials;

    ++wrong_generation.at(
        "test-initiator").inventory_generation;

    check(
        !install_resolver_snapshot(
            initiator_test_trust,
            wrong_generation, 2, now + 60, now),
        "Mismatched credential generation rejected");

    auto unauthorized = credentials;

    unauthorized.at(
        "test-initiator").circuit_initiation_allowed = false;

    check(
        install_resolver_snapshot(
            initiator_test_trust,
            unauthorized, 2, now + 60, now),
        "Restricted credential snapshot installed");

    check(
        !native_trust.resolve("test-initiator", now),
        "Credential without circuit permission rejected");

    auto revoked = credentials;
    revoked.at("test-initiator").revoked = true;

    check(
        install_resolver_snapshot(
            initiator_test_trust,
            revoked, 3, now + 60, now),
        "Revocation snapshot installed");

    check(
        !native_trust.resolve("test-initiator", now),
        "Revoked initiator rejected");

    check(
        !install_resolver_snapshot(
            initiator_test_trust,
            credentials, 2, now + 60, now),
        "Older snapshot cannot reverse revocation");

    native_trust.invalidate();

    check(
        !native_trust.resolve("test-initiator", now),
        "Invalidated Trust state fails closed");

    check(
        !install_resolver_snapshot(
            initiator_test_trust,
            credentials, 3, now + 60, now),
        "Invalidation preserves replay high-water mark");


    aegis::crypto::Ed25519KeyPair trust_authority_ed{};
    aegis::crypto::MlDsa65KeyPair trust_authority_pq{};

    check(
        aegis::crypto::ed25519_generate_key_pair(
            trust_authority_ed) &&
        aegis::crypto::ml_dsa_65_generate_key_pair(
            trust_authority_pq),
        "Independent Trust authority keys generated");

    aegis::crypto::HybridPublicKeys trust_authority_keys{};

    trust_authority_keys.ed25519 =
        trust_authority_ed.public_key;

    trust_authority_keys.ml_dsa_65 =
        trust_authority_pq.public_key;

    SignedNativeTrustSnapshot snapshot{};

    snapshot.trust = initiator_test_trust;
    snapshot.credentials = credentials;
    snapshot.sequence = 1;
    snapshot.issued_at = now;
    snapshot.expires_at = now + 60;

    check(
        sign_native_trust_snapshot(
            snapshot,
            trust_authority_ed.private_key,
            trust_authority_pq.private_key),
        "Trust authority signs complete snapshot");

    const auto verify_snapshot =
        [&](const SignedNativeTrustSnapshot& candidate) {
            return verify_native_trust_snapshot(
                candidate,
                trust_authority_keys,
                initiator_test_trust.relay_id,
                initiator_test_trust.relay_instance_id,
                initiator_test_trust.inventory_generation,
                now);
        };

    check(
        verify_snapshot(snapshot),
        "Authenticated Trust snapshot accepted");

    NativeTrustResolver signed_resolver{trust_authority_keys};

    const auto install_snapshot =
        [&](const SignedNativeTrustSnapshot& candidate) {
            return install_signed_native_trust(
                signed_resolver,
                candidate,
                trust_authority_keys,
                initiator_test_trust.relay_id,
                initiator_test_trust.relay_instance_id,
                initiator_test_trust.inventory_generation,
                now);
        };

    check(
        install_snapshot(snapshot),
        "Verified Trust snapshot installed");

    check(
        signed_resolver.resolve(
            "test-initiator", now).has_value(),
        "Signed snapshot resolves authorized initiator");

    check(
        !install_snapshot(snapshot),
        "Signed snapshot replay rejected");

    auto altered_snapshot = snapshot;

    altered_snapshot.credentials.at(
        "test-initiator").revoked = true;

    check(
        !verify_snapshot(altered_snapshot),
        "Unsigned revocation modification rejected");

    altered_snapshot = snapshot;

    altered_snapshot.credentials.at(
        "test-initiator").circuit_initiation_allowed = false;

    check(
        !verify_snapshot(altered_snapshot),
        "Unsigned permission modification rejected");

    altered_snapshot = snapshot;

    altered_snapshot.credentials.at(
        "test-initiator").keys.ed25519[0] ^= 1;

    check(
        !verify_snapshot(altered_snapshot),
        "Initiator key substitution rejected");

    altered_snapshot = snapshot;

    altered_snapshot.trust.allocation_issuer_keys
        .ed25519[0] ^= 1;

    check(
        !verify_snapshot(altered_snapshot),
        "Allocation issuer substitution rejected");

    altered_snapshot = snapshot;

    altered_snapshot.trust.grant_issuer_keys
        .ml_dsa_65[0] ^= 1;

    check(
        !verify_snapshot(altered_snapshot),
        "Grant issuer substitution rejected");

    altered_snapshot = snapshot;
    altered_snapshot.trust.relay_instance_id += "-other";

    check(
        !verify_snapshot(altered_snapshot),
        "Wrong relay instance snapshot rejected");

    altered_snapshot = snapshot;
    ++altered_snapshot.sequence;

    check(
        !verify_snapshot(altered_snapshot),
        "Unsigned snapshot sequence change rejected");

    altered_snapshot = snapshot;
    ++altered_snapshot.issued_at;

    check(
        !verify_snapshot(altered_snapshot),
        "Future snapshot rejected");

    check(
        !verify_native_trust_snapshot(
            snapshot,
            peer_keys,
            initiator_test_trust.relay_id,
            initiator_test_trust.relay_instance_id,
            initiator_test_trust.inventory_generation,
            now),
        "Untrusted snapshot authority rejected");

    auto signed_revocation = snapshot;

    ++signed_revocation.sequence;

    signed_revocation.credentials.at(
        "test-initiator").revoked = true;

    check(
        sign_native_trust_snapshot(
            signed_revocation,
            trust_authority_ed.private_key,
            trust_authority_pq.private_key) &&
        install_snapshot(signed_revocation),
        "Authenticated revocation installed");

    check(
        !signed_resolver.resolve("test-initiator", now),
        "Signed revocation prevents circuit admission");

    check(
        !install_snapshot(snapshot),
        "Older signed snapshot cannot reverse revocation");



    // Boundary credential security validation.
    {
        NativeBoundaryCredential edge_boundary{};
        edge_boundary.boundary = NativeBoundary::edge;
        edge_boundary.identity = "TEST-BOUNDARY-EDGE";
        edge_boundary.instance_id = "test-edge-instance";
        edge_boundary.address = "2001:db8::10";
        edge_boundary.port = 7000;
        edge_boundary.inventory_generation =
            snapshot.trust.inventory_generation;
        edge_boundary.expires_at = now + 20;
        edge_boundary.revoked = false;

        auto exit_boundary = edge_boundary;
        exit_boundary.boundary = NativeBoundary::exit;
        exit_boundary.identity = "TEST-BOUNDARY-EXIT";
        exit_boundary.instance_id = "test-exit-instance";
        exit_boundary.address = "192.0.2.20";

        check(
            valid_native_boundary(
                edge_boundary,
                snapshot.trust.inventory_generation),
            "Valid IPv6 Edge credential accepted");

        check(
            valid_native_boundary(
                exit_boundary,
                snapshot.trust.inventory_generation),
            "Valid IPv4 Exit credential accepted");

        auto invalid_boundary = exit_boundary;
        invalid_boundary.address = "invalid-address";

        check(
            !valid_native_boundary(
                invalid_boundary,
                snapshot.trust.inventory_generation),
            "Invalid boundary endpoint rejected");

        invalid_boundary = exit_boundary;
        invalid_boundary.port = 0;

        check(
            !valid_native_boundary(
                invalid_boundary,
                snapshot.trust.inventory_generation),
            "Zero boundary port rejected");

        invalid_boundary = exit_boundary;
        ++invalid_boundary.inventory_generation;

        check(
            !valid_native_boundary(
                invalid_boundary,
                snapshot.trust.inventory_generation),
            "Mismatched boundary generation rejected");

        invalid_boundary = exit_boundary;
        invalid_boundary.instance_id.clear();

        check(
            !valid_native_boundary(
                invalid_boundary,
                snapshot.trust.inventory_generation),
            "Missing boundary instance rejected");

        invalid_boundary = exit_boundary;
        invalid_boundary.identity.clear();

        check(
            !valid_native_boundary(
                invalid_boundary,
                snapshot.trust.inventory_generation),
            "Missing boundary identity rejected");

        invalid_boundary = exit_boundary;
        invalid_boundary.expires_at = 0;

        check(
            !valid_native_boundary(
                invalid_boundary,
                snapshot.trust.inventory_generation),
            "Missing boundary expiration rejected");

        invalid_boundary = exit_boundary;
        invalid_boundary.boundary =
            static_cast<NativeBoundary>(255);

        check(
            !valid_native_boundary(
                invalid_boundary,
                snapshot.trust.inventory_generation),
            "Unknown boundary role rejected");

        invalid_boundary = exit_boundary;
        invalid_boundary.address.push_back('\0');
        invalid_boundary.address += "hidden";

        check(
            !valid_native_boundary(
                invalid_boundary,
                snapshot.trust.inventory_generation),
            "Embedded NUL in boundary address rejected");

        auto boundary_snapshot = snapshot;

        boundary_snapshot.boundaries.emplace(
            NativeBoundary::edge, edge_boundary);

        boundary_snapshot.boundaries.emplace(
            NativeBoundary::exit, exit_boundary);

        std::vector<std::uint8_t> boundary_body{};
        std::vector<std::uint8_t> original_body{};

        check(
            encode_native_trust_snapshot(
                snapshot, original_body) &&
            encode_native_trust_snapshot(
                boundary_snapshot, boundary_body) &&
            boundary_body != original_body,
            "Boundary records included in signed snapshot body");

        NativeTrustResolver empty_boundary_resolver{
            trust_authority_keys
        };

        check(
            !empty_boundary_resolver.resolve_boundary(
                ExtensionGrantDirection::outbound, now),
            "Uninitialized outbound boundary resolution rejected");

        check(
            !empty_boundary_resolver.resolve_boundary(
                ExtensionGrantDirection::return_path, now),
            "Uninitialized return boundary resolution rejected");

        auto mismatched_boundary_snapshot =
            boundary_snapshot;

        mismatched_boundary_snapshot.boundaries.at(
            NativeBoundary::exit).boundary =
                NativeBoundary::edge;

        check(
            !encode_native_trust_snapshot(
                mismatched_boundary_snapshot, boundary_body),
            "Boundary role substitution rejected");

        auto duplicate_boundary_snapshot =
            boundary_snapshot;

        duplicate_boundary_snapshot.boundaries.at(
            NativeBoundary::exit).identity =
                edge_boundary.identity;

        check(
            !encode_native_trust_snapshot(
                duplicate_boundary_snapshot, boundary_body),
            "Duplicate Edge and Exit identities rejected");

        auto relay_boundary_snapshot =
            boundary_snapshot;

        relay_boundary_snapshot.boundaries.at(
            NativeBoundary::exit).identity =
                snapshot.trust.relay_id;

        check(
            !encode_native_trust_snapshot(
                relay_boundary_snapshot, boundary_body),
            "Relay cannot identify itself as dedicated boundary");

        auto stale_boundary_snapshot =
            boundary_snapshot;

        ++stale_boundary_snapshot.boundaries.at(
            NativeBoundary::exit).inventory_generation;

        check(
            !encode_native_trust_snapshot(
                stale_boundary_snapshot, boundary_body),
            "Stale boundary generation cannot be encoded");
    }


    // Signed boundary resolution validation.
    {
        auto candidate = snapshot;

        NativeBoundaryCredential edge{};
        edge.boundary = NativeBoundary::edge;
        edge.identity = "TEST-SIGNED-EDGE";
        edge.instance_id = "signed-edge-instance";
        edge.address = "2001:db8::20";
        edge.port = 7000;
        edge.inventory_generation =
            candidate.trust.inventory_generation;
        edge.expires_at = now + 10;
        edge.revoked = false;

        auto exit = edge;
        exit.boundary = NativeBoundary::exit;
        exit.identity = "TEST-SIGNED-EXIT";
        exit.instance_id = "signed-exit-instance";
        exit.address = "192.0.2.30";

        candidate.boundaries.emplace(
            NativeBoundary::edge, edge);

        candidate.boundaries.emplace(
            NativeBoundary::exit, exit);

        NativeTrustResolver boundary_resolver{
            trust_authority_keys
        };

        const auto sign_boundary_snapshot =
            [&](SignedNativeTrustSnapshot& value) {
                return sign_native_trust_snapshot(
                    value,
                    trust_authority_ed.private_key,
                    trust_authority_pq.private_key);
            };

        const auto install_boundary_snapshot =
            [&](const SignedNativeTrustSnapshot& value) {
                return install_signed_native_trust(
                    boundary_resolver,
                    value,
                    trust_authority_keys,
                    snapshot.trust.relay_id,
                    snapshot.trust.relay_instance_id,
                    snapshot.trust.inventory_generation,
                    now);
            };

        check(
            sign_boundary_snapshot(candidate),
            "Complete boundary snapshot hybrid-signed");

        check(
            verify_snapshot(candidate),
            "Signed boundary snapshot authenticated");

        check(
            install_boundary_snapshot(candidate),
            "Authenticated boundary snapshot installed");

        const auto outbound =
            ExtensionGrantDirection::outbound;

        const auto returning =
            ExtensionGrantDirection::return_path;

        const auto resolved_exit =
            boundary_resolver.resolve_boundary(
                outbound, now);

        const auto resolved_edge =
            boundary_resolver.resolve_boundary(
                returning, now);

        check(
            resolved_exit.has_value(),
            "Authenticated outbound boundary resolved");

        check(
            resolved_edge.has_value(),
            "Authenticated return boundary resolved");

        check(
            resolved_exit &&
            resolved_exit->boundary == NativeBoundary::exit &&
            resolved_exit->boundary_id == exit.identity &&
            resolved_exit->boundary_instance_id ==
                exit.instance_id &&
            resolved_exit->boundary_address == exit.address &&
            resolved_exit->boundary_port == exit.port,
            "Outbound resolves exact signed Exit endpoint");

        check(
            resolved_edge &&
            resolved_edge->boundary == NativeBoundary::edge &&
            resolved_edge->boundary_id == edge.identity &&
            resolved_edge->boundary_instance_id ==
                edge.instance_id &&
            resolved_edge->boundary_address == edge.address &&
            resolved_edge->boundary_port == edge.port,
            "Return resolves exact signed Edge endpoint");

        check(
            !boundary_resolver.resolve_boundary(
                static_cast<ExtensionGrantDirection>(255),
                now),
            "Invalid boundary direction rejected");

        check(
            !boundary_resolver.resolve_boundary(
                outbound, 0),
            "Invalid boundary resolution clock rejected");

        check(
            !boundary_resolver.resolve_boundary(
                outbound, exit.expires_at),
            "Expired boundary credential rejected");

        check(
            !boundary_resolver.resolve_boundary(
                returning, candidate.expires_at),
            "Expired boundary snapshot rejected");

        check(
            boundary_resolver.resolve(
                "test-initiator", now).has_value(),
            "Boundary installation preserves initiator Trust");

        std::vector<std::uint8_t> boundary_wire{};

        check(
            encode_native_trust_wire(
                candidate, boundary_wire),
            "Signed boundary snapshot wire encoded");

        SignedNativeTrustSnapshot decoded_boundary{};

        check(
            decode_native_trust_wire(
                boundary_wire, decoded_boundary) &&
            verify_snapshot(decoded_boundary),
            "Received boundary snapshot authenticated");

        std::vector<std::uint8_t> boundary_roundtrip{};

        check(
            encode_native_trust_wire(
                decoded_boundary, boundary_roundtrip) &&
            boundary_roundtrip == boundary_wire,
            "Boundary snapshot canonical wire round trip");

        NativeTrustResolver boundary_wire_resolver{
            trust_authority_keys
        };

        check(
            install_native_trust_wire(
                boundary_wire_resolver,
                boundary_wire,
                trust_authority_keys,
                snapshot.trust.relay_id,
                snapshot.trust.relay_instance_id,
                snapshot.trust.inventory_generation,
                now),
            "Authenticated boundary wire installed");

        const auto received_exit =
            boundary_wire_resolver.resolve_boundary(
                outbound, now);

        const auto received_edge =
            boundary_wire_resolver.resolve_boundary(
                returning, now);

        check(
            received_exit &&
            received_exit->boundary_address == exit.address,
            "Wire-installed Exit endpoint preserved");

        check(
            received_edge &&
            received_edge->boundary_address == edge.address,
            "Wire-installed Edge endpoint preserved");

        auto modified = candidate;

        modified.boundaries.at(
            NativeBoundary::exit).address = "192.0.2.99";

        check(
            !verify_snapshot(modified),
            "Unsigned boundary endpoint substitution rejected");

        modified = candidate;

        modified.boundaries.at(
            NativeBoundary::exit).instance_id =
                "substituted-instance";

        check(
            !verify_snapshot(modified),
            "Unsigned boundary instance substitution rejected");

        modified = candidate;

        modified.boundaries.at(
            NativeBoundary::exit).identity =
                "SUBSTITUTED-EXIT";

        check(
            !verify_snapshot(modified),
            "Unsigned boundary identity substitution rejected");

        modified = candidate;

        modified.boundaries.at(
            NativeBoundary::exit).port = 9000;

        check(
            !verify_snapshot(modified),
            "Unsigned boundary port substitution rejected");

        modified = candidate;

        modified.boundaries.at(
            NativeBoundary::exit).revoked = true;

        check(
            !verify_snapshot(modified),
            "Unsigned boundary revocation rejected");

        modified = candidate;

        ++modified.boundaries.at(
            NativeBoundary::exit).expires_at;

        check(
            !verify_snapshot(modified),
            "Unsigned boundary lifetime extension rejected");

        auto revoked = candidate;
        ++revoked.sequence;

        revoked.boundaries.at(
            NativeBoundary::exit).revoked = true;

        check(
            sign_boundary_snapshot(revoked) &&
            install_boundary_snapshot(revoked),
            "Authenticated Exit revocation installed");

        check(
            !boundary_resolver.resolve_boundary(
                outbound, now),
            "Revoked Exit prevents outbound resolution");

        check(
            boundary_resolver.resolve_boundary(
                returning, now).has_value(),
            "Exit revocation preserves independent Edge");

        check(
            !install_boundary_snapshot(candidate),
            "Older snapshot cannot reverse boundary revocation");

        check(
            !boundary_resolver.resolve_boundary(
                outbound, now),
            "Boundary rollback attempt preserves revocation");

        auto removed = revoked;
        ++removed.sequence;

        removed.boundaries.erase(NativeBoundary::edge);

        check(
            sign_boundary_snapshot(removed) &&
            install_boundary_snapshot(removed),
            "Authenticated boundary removal installed");

        check(
            !boundary_resolver.resolve_boundary(
                returning, now),
            "Removed Edge prevents return resolution");

        boundary_wire_resolver.invalidate();

        check(
            !boundary_wire_resolver.resolve_boundary(
                outbound, now) &&
            !boundary_wire_resolver.resolve_boundary(
                returning, now),
            "Trust invalidation removes boundary authorization");
    }


    // Dual-stack boundary security validation.
    {
        using Family = NativeBoundaryAddressFamily;

        const auto outbound =
            ExtensionGrantDirection::outbound;

        const auto returning =
            ExtensionGrantDirection::return_path;

        auto candidate = snapshot;

        NativeBoundaryCredential edge{};
        edge.boundary = NativeBoundary::edge;
        edge.identity = "TEST-DUALSTACK-EDGE";
        edge.instance_id = "dualstack-edge-instance";
        edge.address = "192.0.2.40";
        edge.port = 7000;
        edge.alternate_address = "2001:db8::40";
        edge.alternate_port = 7001;
        edge.inventory_generation =
            candidate.trust.inventory_generation;
        edge.expires_at = now + 10;
        edge.revoked = false;

        auto exit = edge;
        exit.boundary = NativeBoundary::exit;
        exit.identity = "TEST-DUALSTACK-EXIT";
        exit.instance_id = "dualstack-exit-instance";
        exit.address = "2001:db8::50";
        exit.port = 7100;
        exit.alternate_address = "192.0.2.50";
        exit.alternate_port = 7101;

        const auto generation =
            candidate.trust.inventory_generation;

        check(
            valid_native_boundary(edge, generation),
            "Dual-stack Edge credential accepted");

        check(
            valid_native_boundary(exit, generation),
            "Dual-stack Exit credential accepted");

        auto invalid = edge;
        invalid.alternate_address = "192.0.2.99";

        check(
            !valid_native_boundary(invalid, generation),
            "Duplicate IPv4 endpoint family rejected");

        invalid = exit;
        invalid.alternate_address = "2001:db8::99";

        check(
            !valid_native_boundary(invalid, generation),
            "Duplicate IPv6 endpoint family rejected");

        invalid = edge;
        invalid.alternate_port = 0;

        check(
            !valid_native_boundary(invalid, generation),
            "Alternate endpoint without port rejected");

        invalid = edge;
        invalid.alternate_address.clear();

        check(
            !valid_native_boundary(invalid, generation),
            "Alternate port without endpoint rejected");

        invalid = edge;
        invalid.alternate_address = "::ffff:192.0.2.99";

        check(
            !valid_native_boundary(invalid, generation),
            "IPv4-mapped alternate IPv6 rejected");

        invalid = edge;
        invalid.address = "::ffff:192.0.2.40";

        check(
            !valid_native_boundary(invalid, generation),
            "IPv4-mapped primary IPv6 rejected");

        invalid = edge;
        invalid.alternate_address = "invalid";

        check(
            !valid_native_boundary(invalid, generation),
            "Malformed alternate endpoint rejected");

        invalid = edge;
        invalid.alternate_address.push_back('\0');

        check(
            !valid_native_boundary(invalid, generation),
            "Embedded NUL in alternate endpoint rejected");

        candidate.boundaries.emplace(
            NativeBoundary::edge, edge);

        candidate.boundaries.emplace(
            NativeBoundary::exit, exit);

        const auto sign_dualstack =
            [&](SignedNativeTrustSnapshot& value) {
                return sign_native_trust_snapshot(
                    value,
                    trust_authority_ed.private_key,
                    trust_authority_pq.private_key);
            };

        NativeTrustResolver resolver{
            trust_authority_keys
        };

        const auto install_dualstack =
            [&](const SignedNativeTrustSnapshot& value) {
                return install_signed_native_trust(
                    resolver,
                    value,
                    trust_authority_keys,
                    candidate.trust.relay_id,
                    candidate.trust.relay_instance_id,
                    generation,
                    now);
            };

        check(
            sign_dualstack(candidate),
            "Dual-stack boundary snapshot hybrid-signed");

        check(
            verify_snapshot(candidate),
            "Dual-stack boundary signature verified");

        check(
            install_dualstack(candidate),
            "Authenticated dual-stack snapshot installed");

        const auto matches_endpoint =
            [](const auto& result,
               const auto& credential,
               bool alternate) {
                return result &&
                    result->boundary ==
                        credential.boundary &&
                    result->boundary_id ==
                        credential.identity &&
                    result->boundary_instance_id ==
                        credential.instance_id &&
                    result->boundary_address ==
                        (alternate
                            ? credential.alternate_address
                            : credential.address) &&
                    result->boundary_port ==
                        (alternate
                            ? credential.alternate_port
                            : credential.port);
            };

        check(
            matches_endpoint(
                resolver.resolve_boundary(
                    returning, now, Family::ipv4),
                edge, false),
            "Edge IPv4 endpoint resolved exactly");

        check(
            matches_endpoint(
                resolver.resolve_boundary(
                    returning, now, Family::ipv6),
                edge, true),
            "Edge IPv6 endpoint resolved exactly");

        check(
            matches_endpoint(
                resolver.resolve_boundary(
                    outbound, now, Family::ipv4),
                exit, true),
            "Exit IPv4 endpoint resolved exactly");

        check(
            matches_endpoint(
                resolver.resolve_boundary(
                    outbound, now, Family::ipv6),
                exit, false),
            "Exit IPv6 endpoint resolved exactly");

        check(
            !resolver.resolve_boundary(
                outbound, now,
                static_cast<Family>(255)),
            "Unknown endpoint family rejected");

        check(
            matches_endpoint(
                resolver.resolve_boundary(
                    outbound, now),
                exit, false),
            "Default resolution preserves primary endpoint");


        // Authenticated boundary key resolution.
        {
            auto keyed = candidate;

            auto& keyed_edge = keyed.boundaries.at(
                NativeBoundary::edge);

            auto& keyed_exit = keyed.boundaries.at(
                NativeBoundary::exit);

            // Synthetic credentials only. Operational Edge
            // and Exit keys require independent provisioning.
            keyed_edge.identity_keys = {};
            keyed_exit.identity_keys = {};

            keyed_edge.identity_keys.ed25519.fill(0x31);
            keyed_edge.identity_keys.ml_dsa_65.fill(0x32);
            keyed_exit.identity_keys.ed25519.fill(0x41);
            keyed_exit.identity_keys.ml_dsa_65.fill(0x42);

            const auto verify_resolution =
                [&](auto snapshot,
                    bool expected_edge,
                    bool expected_exit) {
                    NativeTrustResolver resolver{
                        trust_authority_keys
                    };

                    if (!sign_dualstack(snapshot))
                        return false;

                    if (!install_signed_native_trust(
                            resolver,
                            snapshot,
                            trust_authority_keys,
                            snapshot.trust.relay_id,
                            snapshot.trust.relay_instance_id,
                            snapshot.trust.inventory_generation,
                            now)) {
                        return false;
                    }

                    const auto edge_result =
                        resolver.resolve_authenticated_boundary(
                            ExtensionGrantDirection::return_path,
                            now);

                    const auto exit_result =
                        resolver.resolve_authenticated_boundary(
                            ExtensionGrantDirection::outbound,
                            now);

                    return edge_result.has_value() ==
                               expected_edge &&
                           exit_result.has_value() ==
                               expected_exit;
                };

            check(
                verify_resolution(keyed, true, true),
                "Independent boundary keys resolve");

            auto missing = keyed;

            missing.boundaries.at(
                NativeBoundary::exit).identity_keys = {};

            check(
                verify_resolution(missing, true, false),
                "Missing Exit keys prevent authentication");

            auto partial = keyed;

            partial.boundaries.at(
                NativeBoundary::edge)
                    .identity_keys.ml_dsa_65.fill(0);

            check(
                verify_resolution(partial, false, true),
                "Missing PQ identity prevents authentication");

            auto shared = keyed;

            shared.boundaries.at(
                NativeBoundary::exit).identity_keys =
                    keyed_edge.identity_keys;

            check(
                verify_resolution(shared, false, false),
                "Shared boundary identity rejected");

            auto shared_classical = keyed;

            shared_classical.boundaries.at(
                NativeBoundary::exit)
                    .identity_keys.ed25519 =
                        keyed_edge.identity_keys.ed25519;

            check(
                verify_resolution(
                    shared_classical, false, false),
                "Shared classical boundary key rejected");

            auto shared_pq = keyed;

            shared_pq.boundaries.at(
                NativeBoundary::exit)
                    .identity_keys.ml_dsa_65 =
                        keyed_edge.identity_keys.ml_dsa_65;

            check(
                verify_resolution(shared_pq, false, false),
                "Shared PQ boundary key rejected");

            auto authority_overlap = keyed;

            authority_overlap.boundaries.at(
                NativeBoundary::exit).identity_keys =
                    trust_authority_keys;

            check(
                verify_resolution(
                    authority_overlap, true, false),
                "Trust authority cannot serve as Exit identity");

            auto issuer_overlap = keyed;

            issuer_overlap.boundaries.at(
                NativeBoundary::edge).identity_keys =
                    keyed.trust.allocation_issuer_keys;

            check(
                verify_resolution(
                    issuer_overlap, false, true),
                "Allocation issuer cannot serve as Edge identity");

            auto grant_overlap = keyed;

            grant_overlap.boundaries.at(
                NativeBoundary::exit).identity_keys =
                    keyed.trust.grant_issuer_keys;

            check(
                verify_resolution(
                    grant_overlap, true, false),
                "Grant issuer cannot serve as Exit identity");

            auto revoked_keys = keyed;

            revoked_keys.boundaries.at(
                NativeBoundary::exit).revoked = true;

            check(
                verify_resolution(
                    revoked_keys, true, false),
                "Revoked Exit keys cannot authenticate");

            check(
                sign_dualstack(keyed),
                "Boundary identity keys hybrid-signed");

            NativeTrustResolver key_resolver{
                trust_authority_keys
            };

            check(
                install_signed_native_trust(
                    key_resolver,
                    keyed,
                    trust_authority_keys,
                    keyed.trust.relay_id,
                    keyed.trust.relay_instance_id,
                    keyed.trust.inventory_generation,
                    now),
                "Signed boundary key snapshot installed");

            const auto resolved4 =
                key_resolver.resolve_authenticated_boundary(
                    ExtensionGrantDirection::outbound,
                    now,
                    NativeBoundaryAddressFamily::ipv4);

            const auto resolved6 =
                key_resolver.resolve_authenticated_boundary(
                    ExtensionGrantDirection::outbound,
                    now,
                    NativeBoundaryAddressFamily::ipv6);

            check(
                resolved4 && resolved6 &&
                resolved4->identity_keys.ed25519 ==
                    keyed_exit.identity_keys.ed25519 &&
                resolved6->identity_keys.ml_dsa_65 ==
                    keyed_exit.identity_keys.ml_dsa_65,
                "Both address families retain signed identity");

            check(
                resolved4 &&
                resolved4->snapshot_sequence ==
                    keyed.sequence,
                "Resolved keys retain snapshot provenance");

            auto tampered = keyed;

            tampered.boundaries.at(
                NativeBoundary::exit)
                    .identity_keys.ed25519[0] ^= 1;

            NativeTrustResolver tamper_resolver{
                trust_authority_keys
            };

            check(
                !install_signed_native_trust(
                    tamper_resolver,
                    tampered,
                    trust_authority_keys,
                    tampered.trust.relay_id,
                    tampered.trust.relay_instance_id,
                    tampered.trust.inventory_generation,
                    now),
                "Unsigned boundary classical key substitution rejected");

            tampered = keyed;

            tampered.boundaries.at(
                NativeBoundary::exit)
                    .identity_keys.ml_dsa_65[0] ^= 1;

            check(
                !install_signed_native_trust(
                    tamper_resolver,
                    tampered,
                    trust_authority_keys,
                    tampered.trust.relay_id,
                    tampered.trust.relay_instance_id,
                    tampered.trust.inventory_generation,
                    now),
                "Unsigned boundary PQ key substitution rejected");

            auto rotated = keyed;

            ++rotated.sequence;

            rotated.boundaries.at(
                NativeBoundary::exit)
                    .identity_keys.ed25519.fill(0x51);

            rotated.boundaries.at(
                NativeBoundary::exit)
                    .identity_keys.ml_dsa_65.fill(0x52);

            check(
                sign_dualstack(rotated) &&
                install_signed_native_trust(
                    key_resolver,
                    rotated,
                    trust_authority_keys,
                    rotated.trust.relay_id,
                    rotated.trust.relay_instance_id,
                    rotated.trust.inventory_generation,
                    now),
                "Authenticated boundary key rotation installed");

            const auto new_keys =
                key_resolver.resolve_authenticated_boundary(
                    ExtensionGrantDirection::outbound,
                    now);

            check(
                new_keys &&
                new_keys->identity_keys.ed25519 ==
                    rotated.boundaries.at(
                        NativeBoundary::exit)
                            .identity_keys.ed25519,
                "Resolution returns rotated boundary keys");

            check(
                !install_signed_native_trust(
                    key_resolver,
                    keyed,
                    trust_authority_keys,
                    keyed.trust.relay_id,
                    keyed.trust.relay_instance_id,
                    keyed.trust.inventory_generation,
                    now),
                "Older snapshot cannot restore retired keys");

            check(
                !key_resolver.resolve_authenticated_boundary(
                    ExtensionGrantDirection::outbound,
                    rotated.expires_at + 1),
                "Expired snapshot cannot authenticate boundary");

            key_resolver.invalidate();

            check(
                !key_resolver.resolve_authenticated_boundary(
                    ExtensionGrantDirection::outbound,
                    now),
                "Invalidation removes boundary authentication");
        }

        std::vector<std::uint8_t> dualstack_wire{};

        check(
            encode_native_trust_wire(
                candidate, dualstack_wire),
            "Dual-stack Trust wire encoded");

        SignedNativeTrustSnapshot decoded{};

        check(
            decode_native_trust_wire(
                dualstack_wire, decoded) &&
            verify_snapshot(decoded),
            "Received dual-stack Trust authenticated");

        std::vector<std::uint8_t> roundtrip{};

        check(
            encode_native_trust_wire(
                decoded, roundtrip) &&
            roundtrip == dualstack_wire,
            "Dual-stack Trust canonical round trip");

        NativeTrustResolver received{
            trust_authority_keys
        };

        check(
            install_native_trust_wire(
                received,
                dualstack_wire,
                trust_authority_keys,
                candidate.trust.relay_id,
                candidate.trust.relay_instance_id,
                generation,
                now),
            "Dual-stack Trust wire installed");

        check(
            matches_endpoint(
                received.resolve_boundary(
                    outbound, now, Family::ipv4),
                exit, true) &&
            matches_endpoint(
                received.resolve_boundary(
                    returning, now, Family::ipv6),
                edge, true),
            "Wire preserves both alternate endpoints");

        auto modified = candidate;

        modified.boundaries.at(
            NativeBoundary::exit).alternate_address =
                "192.0.2.99";

        check(
            !verify_snapshot(modified),
            "Unsigned alternate address substitution rejected");

        modified = candidate;

        ++modified.boundaries.at(
            NativeBoundary::exit).alternate_port;

        check(
            !verify_snapshot(modified),
            "Unsigned alternate port substitution rejected");

        modified = candidate;

        modified.boundaries.at(
            NativeBoundary::exit).alternate_address.clear();

        modified.boundaries.at(
            NativeBoundary::exit).alternate_port = 0;

        check(
            !verify_snapshot(modified),
            "Unsigned alternate endpoint removal rejected");

        auto revoked = candidate;
        ++revoked.sequence;

        revoked.boundaries.at(
            NativeBoundary::exit).revoked = true;

        check(
            sign_dualstack(revoked) &&
            install_dualstack(revoked),
            "Signed dual-stack Exit revocation installed");

        check(
            !resolver.resolve_boundary(
                outbound, now, Family::ipv4) &&
            !resolver.resolve_boundary(
                outbound, now, Family::ipv6),
            "Exit revocation disables both address families");

        check(
            resolver.resolve_boundary(
                returning, now, Family::ipv4) &&
            resolver.resolve_boundary(
                returning, now, Family::ipv6),
            "Exit revocation preserves dual-stack Edge");

        check(
            !install_dualstack(candidate),
            "Older dual-stack snapshot cannot reverse revocation");

        auto single_family = revoked;
        ++single_family.sequence;

        single_family.boundaries.at(
            NativeBoundary::edge).alternate_address.clear();

        single_family.boundaries.at(
            NativeBoundary::edge).alternate_port = 0;

        check(
            sign_dualstack(single_family) &&
            install_dualstack(single_family),
            "Signed single-family boundary update installed");

        check(
            !resolver.resolve_boundary(
                returning, now, Family::ipv6),
            "Unavailable IPv6 fails closed without fallback");

        check(
            matches_endpoint(
                resolver.resolve_boundary(
                    returning, now, Family::ipv4),
                edge, false),
            "Authorized IPv4 remains available");

        check(
            !received.resolve_boundary(
                outbound, exit.expires_at, Family::ipv4) &&
            !received.resolve_boundary(
                outbound, exit.expires_at, Family::ipv6),
            "Boundary expiration disables both endpoint families");
    }

    std::vector<std::uint8_t> trust_wire{};

    check(
        encode_native_trust_wire(snapshot, trust_wire),
        "Signed Trust snapshot encoded");

    SignedNativeTrustSnapshot decoded_trust{};

    check(
        decode_native_trust_wire(
            trust_wire, decoded_trust),
        "Signed Trust snapshot decoded");

    check(
        verify_snapshot(decoded_trust),
        "Received Trust snapshot authenticated");

    std::vector<std::uint8_t> trust_roundtrip{};

    check(
        encode_native_trust_wire(
            decoded_trust, trust_roundtrip) &&
        trust_roundtrip == trust_wire,
        "Canonical Trust wire round trip");

    NativeTrustResolver transport_resolver{trust_authority_keys};

    const auto install_trust_wire =
        [&](const std::vector<std::uint8_t>& bytes) {
            return install_native_trust_wire(
                transport_resolver,
                bytes,
                trust_authority_keys,
                initiator_test_trust.relay_id,
                initiator_test_trust.relay_instance_id,
                initiator_test_trust.inventory_generation,
                now);
        };

    check(
        install_trust_wire(trust_wire),
        "Authenticated Trust wire installed");

    check(
        transport_resolver.resolve(
            "test-initiator", now).has_value(),
        "Received Trust resolves authorized initiator");

    check(
        !install_trust_wire(trust_wire),
        "Received Trust replay rejected");

    auto malformed_trust = trust_wire;
    malformed_trust[0] ^= 1;

    check(
        !decode_native_trust_wire(
            malformed_trust, decoded_trust),
        "Incorrect Trust wire type rejected");

    malformed_trust = trust_wire;
    malformed_trust[4] = 255;

    check(
        !decode_native_trust_wire(
            malformed_trust, decoded_trust),
        "Unknown Trust wire version rejected");

    malformed_trust = trust_wire;
    malformed_trust[4] = 1;

    check(
        !decode_native_trust_wire(
            malformed_trust, decoded_trust),
        "Obsolete Trust wire version rejected");

    malformed_trust = trust_wire;
    malformed_trust[4] = 2;

    check(
        !decode_native_trust_wire(
            malformed_trust, decoded_trust),
        "Superseded Trust v2 wire rejected");

    malformed_trust = trust_wire;
    malformed_trust.pop_back();

    check(
        !decode_native_trust_wire(
            malformed_trust, decoded_trust),
        "Truncated Trust snapshot rejected");

    malformed_trust = trust_wire;
    malformed_trust.push_back(0);

    check(
        !decode_native_trust_wire(
            malformed_trust, decoded_trust),
        "Trailing Trust bytes rejected");

    check(
        !decode_native_trust_wire(
            {}, decoded_trust),
        "Empty Trust snapshot rejected");

    check(
        verify_snapshot(decoded_trust),
        "Malformed Trust preserves verified output");

    malformed_trust = trust_wire;
    malformed_trust.back() ^= 1;

    NativeTrustResolver rejected_resolver{trust_authority_keys};

    check(
        !install_native_trust_wire(
            rejected_resolver,
            malformed_trust,
            trust_authority_keys,
            initiator_test_trust.relay_id,
            initiator_test_trust.relay_instance_id,
            initiator_test_trust.inventory_generation,
            now),
        "Corrupted Trust signature rejected");

    check(
        !rejected_resolver.resolve(
            "test-initiator", now),
        "Invalid Trust wire cannot authorize initiator");

    std::vector<std::uint8_t> revocation_wire{};

    check(
        encode_native_trust_wire(
            signed_revocation, revocation_wire) &&
        install_trust_wire(revocation_wire),
        "Authenticated revocation received and installed");

    check(
        !transport_resolver.resolve(
            "test-initiator", now),
        "Received revocation blocks admission");

    check(
        !install_trust_wire(trust_wire),
        "Old Trust wire cannot reverse revocation");


    NativeTrustResolver pinned_resolver{
        trust_authority_keys};

    auto substituted_authority = snapshot;
    substituted_authority.sequence = 100;

    check(
        sign_native_trust_snapshot(
            substituted_authority,
            peer_ed.private_key,
            peer_pq.private_key),
        "Alternate authority signs candidate snapshot");

    check(
        !install_signed_native_trust(
            pinned_resolver,
            substituted_authority,
            peer_keys,
            initiator_test_trust.relay_id,
            initiator_test_trust.relay_instance_id,
            initiator_test_trust.inventory_generation,
            now),
        "Caller cannot substitute pinned Trust authority");

    check(
        !pinned_resolver.resolve(
            "test-initiator", now),
        "Substituted authority cannot authorize initiator");

    check(
        install_signed_native_trust(
            pinned_resolver,
            snapshot,
            trust_authority_keys,
            initiator_test_trust.relay_id,
            initiator_test_trust.relay_instance_id,
            initiator_test_trust.inventory_generation,
            now),
        "Original pinned authority remains valid");

    pinned_resolver.invalidate();

    check(
        !install_signed_native_trust(
            pinned_resolver,
            substituted_authority,
            peer_keys,
            initiator_test_trust.relay_id,
            initiator_test_trust.relay_instance_id,
            initiator_test_trust.inventory_generation,
            now),
        "Invalidation does not release authority pin");

    NativeAllocationRegistry disabled{0};

    check(
        disabled.accept(
            wire, trusted, now) ==
                Acceptance::capacity_exhausted,
        "Zero-capacity registry fails closed");


    using namespace aegis::persistence;

    char directory_template[] =
        "/tmp/aegis-allocation-replay-XXXXXX";

    const char* directory =
        ::mkdtemp(directory_template);

    if (directory == nullptr) {
        return EXIT_FAILURE;
    }

    struct Cleanup {
        std::filesystem::path directory;
        ~Cleanup() {
            std::error_code error;
            std::filesystem::remove_all(directory, error);
        }
    } cleanup{directory};

    const auto database =
        cleanup.directory / "allocation-replay.db";

    sqlite3* db = nullptr;

    const auto open_database = [&](int flags) {
        return sqlite3_open_v2(
            database.c_str(), &db, flags, nullptr)
                == SQLITE_OK;
    };

    if (!open_database(
            SQLITE_OPEN_READWRITE |
            SQLITE_OPEN_CREATE)) {
        return EXIT_FAILURE;
    }

    if (sqlite3_exec(
            db,
            "PRAGMA journal_mode=DELETE;"
            "PRAGMA synchronous=FULL;",
            nullptr, nullptr, nullptr) != SQLITE_OK ||
        sqlite3_exec(
            db, allocation_replay_schema,
            nullptr, nullptr, nullptr) != SQLITE_OK) {
        sqlite3_close(db);
        return EXIT_FAILURE;
    }

    {
        SqliteAllocationReplayStore store{db};
        NativeAllocationRegistry durable{store, 1};

        check(
            durable.accept(
                grant_wire, trusted, now) ==
                    Acceptance::invalid_authorization,
            "Invalid authorization not persisted");

        check(
            durable.accept(
                wire, trusted, now) ==
                    Acceptance::accepted,
            "Allocation durably accepted");

        check(
            durable.authorize_extension(
                grant, 41001, trusted, now),
            "Durable allocation authorizes extension");

        check(
            durable.accept(
                second_wire, trusted, now) ==
                    Acceptance::capacity_exhausted,
            "Pending allocation capacity enforced");

        check(
            durable.retire(41001),
            "Durable allocation retired");

        check(
            durable.size() == 0,
            "Retirement releases registry capacity");

        check(
            durable.accept(
                wire, trusted, now) ==
                    Acceptance::duplicate_circuit,
            "Retirement does not release replay protection");

        check(
            durable.accept(
                second_wire, trusted, now) ==
                    Acceptance::accepted,
            "Independent return allocation accepted");

        check(
            durable.prune_expired(now + 60) == 1,
            "Expired setup authorization pruned");

        check(
            durable.size() == 0,
            "Expired allocation releases memory capacity");

        check(
            store.consume(
                std::numeric_limits<std::uint64_t>::max()) ==
                    ReplayAcceptanceResult::accepted,
            "Complete unsigned circuit ID range supported");

        check(
            store.consume(0) ==
                ReplayAcceptanceResult::rejected,
            "Zero circuit ID rejected");
    }

    check(
        sqlite3_close(db) == SQLITE_OK,
        "Persistent connection closed");

    db = nullptr;

    if (!open_database(SQLITE_OPEN_READWRITE)) {
        return EXIT_FAILURE;
    }

    {
        SqliteAllocationReplayStore store{db};
        NativeAllocationRegistry restarted{store, 4};

        check(
            restarted.size() == 0,
            "Restart does not restore session authorization");

        check(
            !restarted.authorize_extension(
                grant, 41001, trusted, now),
            "Restart requires fresh circuit authorization");

        check(
            restarted.accept(
                wire, trusted, now) ==
                    Acceptance::duplicate_circuit,
            "Forward replay rejected after reopen");

        check(
            restarted.accept(
                second_wire, trusted, now) ==
                    Acceptance::duplicate_circuit,
            "Return replay rejected after reopen");

        check(
            restarted.accept(
                replacement_wire, trusted, now) ==
                    Acceptance::duplicate_circuit,
            "Replacement rejected after reopen");

        check(
            restarted.accept(
                third_wire, trusted, now) ==
                    Acceptance::accepted,
            "Fresh allocation accepted after reopen");

        check(
            store.consume(
                std::numeric_limits<std::uint64_t>::max()) ==
                    ReplayAcceptanceResult::rejected,
            "Unsigned maximum replay rejected");

        sqlite3* competing = nullptr;

        if (sqlite3_open_v2(
                database.c_str(), &competing,
                SQLITE_OPEN_READWRITE,
                nullptr) != SQLITE_OK) {
            return EXIT_FAILURE;
        }

        {
            SqliteAllocationReplayStore other{competing};

            check(
                other.consume(41003) ==
                    ReplayAcceptanceResult::rejected,
                "Second connection rejects consumed circuit");
        }

        sqlite3_close(competing);
    }

    sqlite3_close(db);
    db = nullptr;

    if (!open_database(SQLITE_OPEN_READONLY)) {
        return EXIT_FAILURE;
    }

    {
        SqliteAllocationReplayStore store{db};
        NativeAllocationRegistry unavailable{store};

        check(
            unavailable.accept(
                wire, trusted, now) ==
                    Acceptance::storage_error,
            "Read-only storage fails closed");

        check(
            store.quarantined(),
            "Storage failure quarantines replay store");

        check(
            unavailable.size() == 0,
            "Storage failure retains no authorization");

        check(
            !unavailable.authorize_extension(
                grant, 41001, trusted, now),
            "Storage failure cannot authorize extension");
    }

    sqlite3_close(db);
    db = nullptr;

    {
        SqliteAllocationReplayStore missing{nullptr};
        NativeAllocationRegistry unavailable{missing};

        check(
            unavailable.accept(
                wire, trusted, now) ==
                    Acceptance::storage_error,
            "Missing database fails closed");

        check(
            unavailable.size() == 0,
            "Missing database retains no allocation");
    }


    // Separate isolated database for cross-type replay tests.
    // Never use an operational database.

    sqlite3* terminal_replay_db = nullptr;

    const std::string terminal_replay_path =
        std::filesystem::path(database).string() + ".terminal-replay";

    if (sqlite3_open_v2(
            terminal_replay_path.c_str(),
            &terminal_replay_db,
            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE,
            nullptr) != SQLITE_OK) {
        return EXIT_FAILURE;
    }

    if (sqlite3_exec(
            terminal_replay_db,
            "PRAGMA journal_mode=DELETE;"
            "PRAGMA synchronous=FULL;",
            nullptr, nullptr, nullptr) != SQLITE_OK ||
        sqlite3_exec(
            terminal_replay_db,
            allocation_replay_schema,
            nullptr, nullptr, nullptr) != SQLITE_OK) {
        sqlite3_close(terminal_replay_db);
        return EXIT_FAILURE;
    }

    NativeTerminalAdmission durable_terminal_output{};

    const auto admit_terminal =
        [&](SqliteAllocationReplayStore& replay,
            const std::vector<std::uint8_t>& bytes,
            std::uint64_t clock) {
            return admit_durable_native_terminal(
                replay,
                bytes,
                terminal_trust,
                terminal.circuit_id,
                terminal.direction,
                "test-initiator",
                peer_keys,
                clock,
                durable_terminal_output);
        };

    {
        SqliteAllocationReplayStore shared_store{
            terminal_replay_db
        };

        auto invalid_terminal = terminal_admission_wire;
        invalid_terminal.back() ^= 1;

        check(
            !admit_terminal(
                shared_store, invalid_terminal, now),
            "Invalid terminal proof rejected before replay consumption");

        check(
            !admit_terminal(
                shared_store, terminal_admission_wire, now + 30),
            "Expired terminal rejected before replay consumption");

        check(
            admit_terminal(
                shared_store, terminal_admission_wire, now),
            "Authenticated terminal durably admitted");

        check(
            durable_terminal_output.authorization.binding.circuit_id ==
                terminal.circuit_id,
            "Durable admission preserves authenticated terminal binding");

        check(
            !admit_terminal(
                shared_store, terminal_admission_wire, now),
            "Repeated terminal admission rejected");

        check(
            shared_store.consume(terminal.circuit_id) ==
                ReplayAcceptanceResult::rejected,
            "Terminal admission consumes shared circuit namespace");

        check(
            shared_store.consume(return_terminal.circuit_id) ==
                ReplayAcceptanceResult::accepted,
            "Shared replay store consumes independent circuit");

        check(
            !admit_durable_native_terminal(
                shared_store,
                return_admission_wire,
                return_terminal_trust,
                return_terminal.circuit_id,
                return_terminal.direction,
                "test-initiator",
                peer_keys,
                now,
                durable_terminal_output),
            "Previously consumed circuit cannot become terminal");

        check(
            durable_terminal_output.authorization.binding.circuit_id ==
                terminal.circuit_id,
            "Rejected terminal admission preserves verified output");
    }

    check(
        sqlite3_close(terminal_replay_db) == SQLITE_OK,
        "Terminal replay database closed");

    terminal_replay_db = nullptr;

    if (sqlite3_open_v2(
            terminal_replay_path.c_str(),
            &terminal_replay_db,
            SQLITE_OPEN_READWRITE,
            nullptr) != SQLITE_OK) {
        return EXIT_FAILURE;
    }

    {
        SqliteAllocationReplayStore reopened{
            terminal_replay_db
        };

        check(
            !admit_terminal(
                reopened, terminal_admission_wire, now),
            "Terminal replay rejected after database reopen");

        check(
            reopened.consume(terminal.circuit_id) ==
                ReplayAcceptanceResult::rejected,
            "Shared replay protection survives database reopen");
    }

    sqlite3_close(terminal_replay_db);
    terminal_replay_db = nullptr;

    {
        SqliteAllocationReplayStore missing_terminal_store{
            nullptr
        };

        check(
            !admit_terminal(
                missing_terminal_store,
                terminal_admission_wire,
                now),
            "Unavailable durable storage rejects terminal admission");
    }

    std::filesystem::remove(terminal_replay_path);


    // Native boundary possession proof validation.
    {
        NativeBoundaryChallenge challenge{};
        challenge[0] = 1;
        challenge[31] = 2;

        const std::vector<std::uint8_t> transcript{
            1, 2, 3, 4, 5
        };

        aegis::crypto::HybridSignature proof{};

        check(
            sign_native_boundary_peer_proof(
                terminal_auth.binding,
                challenge,
                transcript,
                trust_authority_ed.private_key,
                trust_authority_pq.private_key,
                proof),
            "Boundary possession proof signed");

        // Independently generated relay identity.
        {
            namespace c = aegis::crypto;
            namespace ctl = aegis::control;

            c::Ed25519KeyPair relay_ed{};
            c::MlDsa65KeyPair relay_pq{};

            const bool generated =
                c::ed25519_generate_key_pair(relay_ed) &&
                c::ml_dsa_65_generate_key_pair(relay_pq);

            check(
                generated,
                "Independent terminal relay identity generated");

            c::HybridPublicKeys relay_keys{
                relay_ed.public_key,
                relay_pq.public_key
            };

            ctl::NativeBoundaryChallenge relay_challenge{};

            const bool fresh =
                RAND_bytes(
                    relay_challenge.data(),
                    static_cast<int>(
                        relay_challenge.size())) == 1;

            check(
                fresh,
                "Receiving boundary generates fresh relay challenge");

            c::HybridSignature relay_proof{};

            check(
                generated && fresh &&
                ctl::sign_native_boundary_relay_proof(
                    terminal_auth.binding,
                    relay_challenge,
                    transcript,
                    relay_ed.private_key,
                    relay_pq.private_key,
                    relay_proof),
                "Terminal relay signs independent identity proof");

            const auto verify_relay =
                [&](const auto& auth,
                    const auto& keys,
                    const auto& nonce,
                    const auto& message,
                    const auto& signature,
                    std::uint64_t wall_now) {
                    return ctl::verify_native_boundary_relay_proof(
                        auth,
                        terminal_trust,
                        terminal_auth.binding.circuit_id,
                        terminal_auth.binding.direction,
                        keys,
                        nonce,
                        message,
                        signature,
                        wall_now);
                };

            check(
                verify_relay(
                    terminal_auth, relay_keys,
                    relay_challenge, transcript,
                    relay_proof, now),
                "Boundary authenticates independent relay identity");

            auto changed_nonce = relay_challenge;
            changed_nonce[0] ^= 1;

            check(
                !verify_relay(
                    terminal_auth, relay_keys,
                    changed_nonce, transcript,
                    relay_proof, now),
                "Relay proof rejects changed challenge");

            auto changed_transcript = transcript;
            changed_transcript[0] ^= 1;

            check(
                !verify_relay(
                    terminal_auth, relay_keys,
                    relay_challenge, changed_transcript,
                    relay_proof, now),
                "Relay proof rejects changed transcript");

            auto changed_auth = terminal_auth;
            changed_auth.binding.circuit_id ^= 1;

            check(
                !verify_relay(
                    changed_auth, relay_keys,
                    relay_challenge, transcript,
                    relay_proof, now),
                "Relay proof rejects cross-circuit substitution");

            auto changed_keys = relay_keys;
            changed_keys.ed25519[0] ^= 1;

            check(
                !verify_relay(
                    terminal_auth, changed_keys,
                    relay_challenge, transcript,
                    relay_proof, now),
                "Relay proof rejects substituted classical identity");

            changed_keys = relay_keys;
            changed_keys.ml_dsa_65[0] ^= 1;

            check(
                !verify_relay(
                    terminal_auth, changed_keys,
                    relay_challenge, transcript,
                    relay_proof, now),
                "Relay proof rejects substituted PQ identity");

            c::HybridSignature reflected{};

            check(
                ctl::sign_native_boundary_peer_proof(
                    terminal_auth.binding,
                    relay_challenge,
                    transcript,
                    relay_ed.private_key,
                    relay_pq.private_key,
                    reflected) &&
                !verify_relay(
                    terminal_auth, relay_keys,
                    relay_challenge, transcript,
                    reflected, now),
                "Boundary proof cannot substitute for relay proof");

            check(
                !ctl::verify_native_boundary_peer_proof(
                    terminal_auth,
                    terminal_trust,
                    terminal_auth.binding.circuit_id,
                    terminal_auth.binding.direction,
                    relay_keys,
                    relay_challenge,
                    transcript,
                    relay_proof,
                    now),
                "Relay proof cannot substitute for boundary proof");

            check(
                !verify_relay(
                    terminal_auth, relay_keys,
                    relay_challenge, transcript,
                    relay_proof,
                    terminal_auth.binding.expires_at_unix_seconds),
                "Expired terminal relay authorization rejected");

            changed_keys = relay_keys;
            changed_keys.ed25519 =
                terminal_trust.relay.allocation_issuer_keys.ed25519;

            check(
                !verify_relay(
                    terminal_auth, changed_keys,
                    relay_challenge, transcript,
                    relay_proof, now),
                "Allocation issuer cannot substitute relay identity");

            changed_keys = relay_keys;
            changed_keys.ml_dsa_65 =
                terminal_trust.relay.grant_issuer_keys.ml_dsa_65;

            check(
                !verify_relay(
                    terminal_auth, changed_keys,
                    relay_challenge, transcript,
                    relay_proof, now),
                "Grant issuer cannot substitute relay identity");
        }



        // Fresh hybrid exchange and complete relay-side
        // boundary handshake integration.
        {
            namespace c = aegis::crypto;
            namespace ctl = aegis::control;

            using State = ctl::NativeBoundaryHandshakeState;
            using Phase = ctl::NativeBoundaryHandshakePhase;
            using Role = ctl::NativeBoundaryConfirmationRole;

            c::X25519KeyPair relay_x{};
            c::X25519KeyPair boundary_x{};
            c::MlKem768KeyPair boundary_kem{};

            c::X25519SharedSecret relay_classical{};
            c::X25519SharedSecret boundary_classical{};

            c::MlKem768Ciphertext ciphertext{};
            c::MlKem768SharedSecret relay_pq{};
            c::MlKem768SharedSecret boundary_pq{};

            const bool exchanged =
                c::x25519_generate_key_pair(relay_x) &&
                c::x25519_generate_key_pair(boundary_x) &&
                c::ml_kem_768_generate_key_pair(boundary_kem) &&
                c::x25519_derive_shared_secret(
                    relay_x.private_key,
                    boundary_x.public_key,
                    relay_classical) &&
                c::x25519_derive_shared_secret(
                    boundary_x.private_key,
                    relay_x.public_key,
                    boundary_classical) &&
                c::ml_kem_768_encapsulate(
                    boundary_kem.public_key,
                    ciphertext,
                    relay_pq) &&
                c::ml_kem_768_decapsulate(
                    boundary_kem.private_key,
                    ciphertext,
                    boundary_pq);

            check(exchanged,
                "Fresh boundary hybrid exchange completed");

            const auto equal =
                [](const auto& a, const auto& b) {
                    return a.size() == b.size() &&
                        CRYPTO_memcmp(
                            a.data(), b.data(), a.size()) == 0;
                };

            check(
                exchanged &&
                equal(relay_classical, boundary_classical),
                "Fresh X25519 peer secrets agree");

            check(
                exchanged &&
                equal(relay_pq, boundary_pq),
                "Fresh ML-KEM peer secrets agree");

            std::vector<std::uint8_t> exchange_transcript{};

            const auto append = [&](const auto& bytes) {
                exchange_transcript.insert(
                    exchange_transcript.end(),
                    bytes.begin(), bytes.end());
            };

            append(relay_x.public_key);
            append(boundary_x.public_key);
            append(boundary_kem.public_key);
            append(ciphertext);

            State state{};
            const auto mono = State::Clock::now();
            const auto nonce = state.begin(mono);

            check(
                nonce.has_value(),
                "Positive hybrid handshake challenge issued");

            c::HybridSignature boundary_signature{};

            const bool signed_proof =
                nonce.has_value() &&
                ctl::sign_native_boundary_peer_proof(
                    terminal_auth.binding,
                    *nonce,
                    exchange_transcript,
                    trust_authority_ed.private_key,
                    trust_authority_pq.private_key,
                    boundary_signature);

            check(
                signed_proof,
                "Fresh hybrid exchange transcript signed");

            const bool authenticated =
                exchanged && signed_proof &&
                state.authenticate_boundary(
                    terminal_auth,
                    terminal_trust,
                    terminal_auth.binding.circuit_id,
                    terminal_auth.binding.direction,
                    trust_authority_keys,
                    exchange_transcript,
                    boundary_signature,
                    relay_classical,
                    relay_pq,
                    now,
                    mono);

            check(
                authenticated &&
                state.phase() == Phase::peer_authenticated,
                "Fresh hybrid boundary identity authenticated");

            c::HybridTranscriptHash boundary_hash{};
            ctl::NativeBoundaryTrafficKeys boundary_keys{};

            const bool boundary_derived =
                nonce.has_value() &&
                ctl::compute_native_boundary_transcript_hash(
                    terminal_auth.binding,
                    *nonce,
                    exchange_transcript,
                    boundary_hash) &&
                ctl::derive_native_boundary_traffic_keys(
                    boundary_classical,
                    boundary_pq,
                    boundary_hash,
                    boundary_keys);

            check(
                boundary_derived,
                "Boundary independently derives transport keys");

            ctl::NativeBoundaryConfirmation boundary_proof{};
            ctl::NativeBoundaryConfirmation relay_proof{};
            ctl::NativeBoundaryConfirmation ack{};

            const bool confirmed =
                authenticated && boundary_derived &&
                ctl::make_native_boundary_confirmation(
                    boundary_keys.confirmation,
                    boundary_hash,
                    Role::boundary,
                    boundary_proof) &&
                state.confirm_relay(
                    boundary_proof,
                    mono,
                    relay_proof);

            check(
                confirmed &&
                state.phase() == Phase::relay_confirmed,
                "Relay verifies fresh boundary confirmation");

            const bool relay_verified =
                confirmed &&
                ctl::verify_native_boundary_confirmation(
                    boundary_keys.confirmation,
                    boundary_hash,
                    Role::relay,
                    relay_proof);

            check(
                relay_verified,
                "Boundary verifies fresh relay key possession");

            const bool established =
                relay_verified &&
                ctl::make_native_boundary_confirmation(
                    boundary_keys.confirmation,
                    boundary_hash,
                    Role::acknowledgment,
                    ack) &&
                state.finish(ack, mono);

            check(
                established &&
                state.phase() == Phase::established,
                "Fresh hybrid handshake reaches established state");

            ctl::NativeBoundaryTrafficKeys relay_keys{};

            const bool released =
                established &&
                state.take_traffic_keys(relay_keys);

            check(
                released &&
                equal(
                    relay_keys.relay_to_boundary,
                    boundary_keys.relay_to_boundary) &&
                equal(
                    relay_keys.boundary_to_relay,
                    boundary_keys.boundary_to_relay),
                "Established peers possess matching traffic keys");

            check(
                released &&
                std::all_of(
                    relay_keys.confirmation.data(),
                    relay_keys.confirmation.data() +
                        relay_keys.confirmation.size(),
                    [](std::uint8_t b) { return b == 0; }),
                "Completed handshake confirmation key cleansed");

            check(
                !state.take_traffic_keys(relay_keys) &&
                state.phase() == Phase::closed,
                "Established traffic keys released only once");
        }

        const auto verify =
            [&](const auto& auth,
                const auto& context,
                const auto& keys,
                const auto& nonce,
                const auto& message,
                const auto& signature,
                std::uint64_t time) {
                return verify_native_boundary_peer_proof(
                    auth,
                    context,
                    auth.binding.circuit_id,
                    auth.binding.direction,
                    keys,
                    nonce,
                    message,
                    signature,
                    time);
            };

        check(
            verify(
                terminal_auth, terminal_trust,
                trust_authority_keys, challenge,
                transcript, proof, now),
            "Trusted boundary possession authenticated");

        auto changed_challenge = challenge;
        changed_challenge[0] ^= 1;

        check(
            !verify(
                terminal_auth, terminal_trust,
                trust_authority_keys, changed_challenge,
                transcript, proof, now),
            "Boundary proof rejects different challenge");

        auto changed_transcript = transcript;
        changed_transcript[0] ^= 1;

        check(
            !verify(
                terminal_auth, terminal_trust,
                trust_authority_keys, challenge,
                changed_transcript, proof, now),
            "Boundary proof rejects changed transcript");

        check(
            !verify(
                terminal_auth, terminal_trust,
                peer_keys, challenge,
                transcript, proof, now),
            "Boundary proof rejects unrelated identity keys");

        check(
            !verify(
                return_terminal_auth,
                return_terminal_trust,
                trust_authority_keys, challenge,
                transcript, proof, now),
            "Exit proof cannot authenticate independent Edge");

        check(
            !verify(
                terminal_auth, terminal_trust,
                trust_authority_keys, challenge,
                transcript, proof,
                terminal_auth.binding.expires_at_unix_seconds + 1),
            "Expired boundary setup proof rejected");

        NativeBoundaryChallenge zero{};

        std::vector<std::uint8_t> encoded{};

        check(
            !encode_native_boundary_peer_proof(
                terminal_auth.binding,
                zero, transcript, encoded),
            "Zero boundary challenge rejected");

        check(
            !encode_native_boundary_peer_proof(
                terminal_auth.binding,
                challenge, {}, encoded),
            "Empty boundary transcript rejected");

        const std::vector<std::uint8_t> oversized(
            65537, 1);

        check(
            !encode_native_boundary_peer_proof(
                terminal_auth.binding,
                challenge, oversized, encoded),
            "Oversized boundary transcript rejected");

        check(
            !verify_native_boundary_peer_proof(
                terminal_auth,
                terminal_trust,
                terminal_auth.binding.circuit_id + 1,
                terminal_auth.binding.direction,
                trust_authority_keys,
                challenge,
                transcript,
                proof,
                now),
            "Boundary proof rejects cross-circuit use");

        check(
            !verify_native_boundary_peer_proof(
                terminal_auth,
                terminal_trust,
                terminal_auth.binding.circuit_id,
                ExtensionGrantDirection::return_path,
                trust_authority_keys,
                challenge,
                transcript,
                proof,
                now),
            "Boundary proof rejects wrong direction");
    }


    // Single-use boundary authentication challenge lifecycle.
    {
        using State = NativeBoundaryChallengeState;
        using namespace std::chrono;

        const auto tick = State::Clock::now();

        const std::vector<std::uint8_t> transcript{
            11, 22, 33, 44
        };

        State first{};
        State second{};

        check(
            !first.pending(tick),
            "Uninitialized challenge is unavailable");

        const auto nonce = first.issue(tick);
        const auto other = second.issue(tick);

        check(
            nonce.has_value(),
            "Fresh random boundary challenge issued");

        check(
            other.has_value(),
            "Independent connection challenge issued");

        check(
            nonce && other && *nonce != *other,
            "Independent connections have distinct challenges");

        check(
            first.pending(tick),
            "Fresh challenge pending authentication");

        check(
            !first.issue(tick),
            "Pending challenge cannot be replaced");

        aegis::crypto::HybridSignature proof{};

        check(
            nonce &&
            sign_native_boundary_peer_proof(
                terminal_auth.binding,
                *nonce,
                transcript,
                trust_authority_ed.private_key,
                trust_authority_pq.private_key,
                proof),
            "Fresh challenge proof signed");

        const auto authenticate =
            [&](State& state,
                const auto& keys,
                const auto& signature,
                State::Clock::time_point when) {
                return state.authenticate(
                    terminal_auth,
                    terminal_trust,
                    terminal_auth.binding.circuit_id,
                    terminal_auth.binding.direction,
                    keys,
                    transcript,
                    signature,
                    now,
                    when);
            };

        check(
            authenticate(
                first, trust_authority_keys, proof, tick),
            "Fresh challenge authenticated");

        check(
            !first.pending(tick),
            "Successful authentication consumes challenge");

        check(
            !authenticate(
                first, trust_authority_keys, proof, tick),
            "Successful proof cannot be replayed");

        check(
            !first.issue(tick),
            "Consumed challenge state cannot be reused");

        check(
            !authenticate(
                second, trust_authority_keys, proof, tick),
            "Captured proof rejected on another connection");

        check(
            !second.pending(tick),
            "Failed authentication consumes challenge");

        State expired{};

        check(
            expired.issue(tick, seconds{1}).has_value(),
            "Short-lived challenge issued");

        check(
            !expired.pending(tick + seconds{1}),
            "Challenge expires at monotonic deadline");

        check(
            !authenticate(
                expired,
                trust_authority_keys,
                proof,
                tick + seconds{1}),
            "Expired challenge rejects authentication");

        State invalid_lifetime{};

        check(
            !invalid_lifetime.issue(tick, seconds{0}),
            "Zero challenge lifetime rejected");

        check(
            !invalid_lifetime.issue(tick, seconds{61}),
            "Excessive challenge lifetime rejected");

        State reversed_clock{};

        check(
            reversed_clock.issue(tick).has_value() &&
            !reversed_clock.pending(tick - seconds{1}),
            "Earlier monotonic time rejected");

        State cancelled{};

        check(
            cancelled.issue(tick).has_value(),
            "Cancellation test challenge issued");

        cancelled.invalidate();

        check(
            !cancelled.pending(tick) &&
            !cancelled.issue(tick),
            "Cancelled challenge permanently unavailable");
    }


    // Boundary transport key schedule isolation.
    {
        aegis::crypto::X25519SharedSecret classical{};
        aegis::crypto::MlKem768SharedSecret pq{};
        aegis::crypto::HybridTranscriptHash transcript{};

        std::fill_n(
            classical.data(), classical.size(), 0x31);

        std::fill_n(
            pq.data(), pq.size(), 0x42);

        transcript.fill(0x53);

        const auto equal =
            [](const auto& a, const auto& b) {
                return a.size() == b.size() &&
                    std::equal(
                        a.data(),
                        a.data() + a.size(),
                        b.data());
            };

        aegis::control::NativeBoundaryTrafficKeys first{};
        aegis::control::NativeBoundaryTrafficKeys second{};

        check(
            aegis::control::derive_native_boundary_traffic_keys(
                classical, pq, transcript, first),
            "Boundary hybrid traffic keys derived");

        check(
            aegis::control::derive_native_boundary_traffic_keys(
                classical, pq, transcript, second),
            "Independent peer derives matching boundary keys");

        check(
            equal(first.relay_to_boundary,
                  second.relay_to_boundary) &&
            equal(first.boundary_to_relay,
                  second.boundary_to_relay) &&
            equal(first.confirmation,
                  second.confirmation),
            "Boundary peer key agreement");

        check(
            !equal(first.relay_to_boundary,
                   first.boundary_to_relay),
            "Boundary directional keys separated");

        check(
            !equal(first.confirmation,
                   first.relay_to_boundary) &&
            !equal(first.confirmation,
                   first.boundary_to_relay),
            "Boundary confirmation key separated");

        auto changed_transcript = transcript;
        changed_transcript[0] ^= 1;

        check(
            aegis::control::derive_native_boundary_traffic_keys(
                classical, pq, changed_transcript, second) &&
            !equal(first.relay_to_boundary,
                   second.relay_to_boundary) &&
            !equal(first.boundary_to_relay,
                   second.boundary_to_relay) &&
            !equal(first.confirmation,
                   second.confirmation),
            "Changed transcript changes all boundary keys");

        classical.data()[0] ^= 1;

        check(
            aegis::control::derive_native_boundary_traffic_keys(
                classical, pq, transcript, second) &&
            !equal(first.relay_to_boundary,
                   second.relay_to_boundary),
            "Boundary keys depend on classical secret");

        classical.data()[0] ^= 1;
        pq.data()[0] ^= 1;

        check(
            aegis::control::derive_native_boundary_traffic_keys(
                classical, pq, transcript, second) &&
            !equal(first.relay_to_boundary,
                   second.relay_to_boundary),
            "Boundary keys depend on PQ secret");

        pq.data()[0] ^= 1;

        aegis::crypto::HybridTrafficKeys onion{};

        check(
            aegis::crypto::derive_hybrid_traffic_keys_v2(
                classical, pq, transcript,
                42001, "TEST-RELAY", onion) &&
            !equal(first.relay_to_boundary,
                   onion.forward_key) &&
            !equal(first.boundary_to_relay,
                   onion.reverse_key),
            "Boundary keys isolated from onion circuit keys");

        aegis::crypto::X25519SharedSecret missing_classical{};
        aegis::crypto::MlKem768SharedSecret missing_pq{};
        aegis::crypto::HybridTranscriptHash missing_transcript{};

        check(
            !aegis::control::derive_native_boundary_traffic_keys(
                missing_classical, pq, transcript, second),
            "Missing classical secret rejected");

        check(
            !aegis::control::derive_native_boundary_traffic_keys(
                classical, missing_pq, transcript, second),
            "Missing PQ secret rejected");

        check(
            !aegis::control::derive_native_boundary_traffic_keys(
                classical, pq, missing_transcript, second),
            "Missing transcript rejected");

        check(
            aegis::control::derive_native_boundary_traffic_keys(
                classical, pq, transcript, second) &&
            !aegis::control::derive_native_boundary_traffic_keys(
                classical, missing_pq, transcript, second) &&
            equal(first.relay_to_boundary,
                  second.relay_to_boundary) &&
            equal(first.boundary_to_relay,
                  second.boundary_to_relay) &&
            equal(first.confirmation,
                  second.confirmation),
            "Rejected derivation preserves previous output");
    }


    // Boundary key possession and role separation.
    {
        using Role =
            aegis::control::NativeBoundaryConfirmationRole;

        using Confirmation =
            aegis::control::NativeBoundaryConfirmation;

        using aegis::control::make_native_boundary_confirmation;
        using aegis::control::verify_native_boundary_confirmation;

        aegis::crypto::X25519SharedSecret classical{};
        aegis::crypto::MlKem768SharedSecret pq{};
        aegis::crypto::HybridTranscriptHash transcript{};

        std::fill_n(
            classical.data(), classical.size(), 0x61);

        std::fill_n(
            pq.data(), pq.size(), 0x72);

        transcript.fill(0x83);

        aegis::control::NativeBoundaryTrafficKeys relay{};
        aegis::control::NativeBoundaryTrafficKeys boundary{};

        check(
            aegis::control::derive_native_boundary_traffic_keys(
                classical, pq, transcript, relay) &&
            aegis::control::derive_native_boundary_traffic_keys(
                classical, pq, transcript, boundary),
            "Independent boundary confirmation keys derived");

        Confirmation relay_proof{};
        Confirmation boundary_proof{};
        Confirmation acknowledgment{};

        check(
            make_native_boundary_confirmation(
                relay.confirmation, transcript,
                Role::relay, relay_proof),
            "Relay key possession proof generated");

        check(
            verify_native_boundary_confirmation(
                boundary.confirmation, transcript,
                Role::relay, relay_proof),
            "Boundary verifies relay key possession");

        check(
            make_native_boundary_confirmation(
                boundary.confirmation, transcript,
                Role::boundary, boundary_proof),
            "Boundary key possession proof generated");

        check(
            verify_native_boundary_confirmation(
                relay.confirmation, transcript,
                Role::boundary, boundary_proof),
            "Relay verifies boundary key possession");

        check(
            make_native_boundary_confirmation(
                boundary.confirmation, transcript,
                Role::acknowledgment, acknowledgment) &&
            verify_native_boundary_confirmation(
                relay.confirmation, transcript,
                Role::acknowledgment, acknowledgment),
            "Boundary acknowledgment authenticated");

        check(
            relay_proof != boundary_proof &&
            relay_proof != acknowledgment &&
            boundary_proof != acknowledgment,
            "Confirmation roles cryptographically separated");

        check(
            !verify_native_boundary_confirmation(
                relay.confirmation, transcript,
                Role::boundary, relay_proof),
            "Reflected relay confirmation rejected");

        check(
            !verify_native_boundary_confirmation(
                relay.confirmation, transcript,
                Role::acknowledgment, boundary_proof),
            "Boundary proof cannot replace acknowledgment");

        auto modified = boundary_proof;
        modified[0] ^= 1;

        check(
            !verify_native_boundary_confirmation(
                relay.confirmation, transcript,
                Role::boundary, modified),
            "Tampered boundary confirmation rejected");

        auto changed_transcript = transcript;
        changed_transcript[0] ^= 1;

        check(
            !verify_native_boundary_confirmation(
                relay.confirmation, changed_transcript,
                Role::boundary, boundary_proof),
            "Confirmation cannot cross handshake transcripts");

        check(
            !verify_native_boundary_confirmation(
                relay.relay_to_boundary, transcript,
                Role::boundary, boundary_proof),
            "Traffic key cannot replace confirmation key");

        aegis::crypto::HkdfSha256Key missing_key{};

        check(
            !verify_native_boundary_confirmation(
                missing_key, transcript,
                Role::boundary, boundary_proof),
            "Missing confirmation key rejected");

        aegis::crypto::HybridTranscriptHash missing_transcript{};

        check(
            !verify_native_boundary_confirmation(
                relay.confirmation, missing_transcript,
                Role::boundary, boundary_proof),
            "Missing confirmation transcript rejected");

        auto preserved = boundary_proof;

        check(
            !make_native_boundary_confirmation(
                relay.confirmation, transcript,
                static_cast<Role>(255), preserved) &&
            preserved == boundary_proof,
            "Unknown confirmation role rejected without output change");

        pq.data()[0] ^= 1;

        check(
            aegis::control::derive_native_boundary_traffic_keys(
                classical, pq, transcript, boundary) &&
            !verify_native_boundary_confirmation(
                boundary.confirmation, transcript,
                Role::boundary, boundary_proof),
            "Mismatched hybrid secret prevents confirmation");
    }


    // Connection-owned boundary handshake lifecycle.
    {
        using State =
            aegis::control::NativeBoundaryHandshakeState;

        using Phase =
            aegis::control::NativeBoundaryHandshakePhase;

        const auto now = State::Clock::now();

        State initial{};

        check(
            initial.phase() == Phase::idle,
            "Boundary handshake begins idle");

        aegis::control::NativeBoundaryTrafficKeys keys{};

        check(
            !initial.take_traffic_keys(keys) &&
            initial.phase() == Phase::closed,
            "Unauthenticated transport key access rejected");

        check(
            !initial.begin(now),
            "Closed handshake cannot be restarted");

        State pending{};

        const auto challenge = pending.begin(now);

        check(
            challenge.has_value() &&
            pending.phase() == Phase::challenged,
            "Boundary handshake enters challenged state");

        check(
            !pending.begin(now) &&
            pending.phase() == Phase::closed,
            "Duplicate handshake initiation rejected");

        State premature{};

        check(
            premature.begin(now).has_value(),
            "Premature confirmation test initialized");

        aegis::control::NativeBoundaryConfirmation proof{};
        aegis::control::NativeBoundaryConfirmation response{};

        check(
            !premature.confirm_relay(
                proof, now, response) &&
            premature.phase() == Phase::closed,
            "Confirmation before identity authentication rejected");

        State early_ack{};

        check(
            early_ack.begin(now).has_value(),
            "Early acknowledgment test initialized");

        check(
            !early_ack.finish(proof, now) &&
            early_ack.phase() == Phase::closed,
            "Acknowledgment before mutual confirmation rejected");

        State cancelled{};

        check(
            cancelled.begin(now).has_value(),
            "Cancellation test initialized");

        cancelled.close();

        check(
            cancelled.phase() == Phase::closed &&
            !cancelled.take_traffic_keys(keys),
            "Cancelled handshake cannot release keys");

        State first{};
        State second{};

        const auto a = first.begin(now);
        const auto b = second.begin(now);

        check(
            a && b && *a != *b,
            "Independent handshake states use distinct challenges");

        first.close();

        check(
            second.phase() == Phase::challenged,
            "Closing one handshake preserves independent connection");

        second.close();

        check(
            !second.begin(now),
            "Retired handshake cannot be reused");
    }


    // Authenticated connection record processing.
    {
        namespace c = aegis::crypto;
        namespace ctl = aegis::control;

        using Channel = ctl::NativeBoundaryRecordChannel;
        using Direction = ctl::NativeBoundaryRecordDirection;

        const auto make_key = [](std::uint8_t value) {
            c::ChaCha20Poly1305Key key{};
            std::fill_n(key.data(), key.size(), value);
            return key;
        };

        const std::vector<std::uint8_t> message{
            'A', 'e', 'g', 'i', 's', 'R', 'o', 'u', 't', 'e'
        };

        Channel sender{
            make_key(0x41),
            Direction::relay_to_boundary
        };

        Channel receiver{
            make_key(0x41),
            Direction::relay_to_boundary
        };

        ctl::NativeBoundaryRecord first{};
        ctl::NativeBoundaryRecord second{};
        std::vector<std::uint8_t> recovered{};

        check(
            sender.active() && receiver.active(),
            "Independent record channels initialized");

        check(
            sender.seal(message, first) &&
            first.sequence == 0,
            "First boundary record encrypted");

        check(
            first.encrypted.ciphertext != message,
            "Boundary ciphertext differs from plaintext");

        check(
            receiver.open(first, recovered) &&
            recovered == message,
            "Authenticated boundary record decrypted");

        check(
            sender.seal(message, second) &&
            second.sequence == 1,
            "Second boundary record uses next sequence");

        check(
            first.encrypted.ciphertext !=
                second.encrypted.ciphertext,
            "Repeated plaintext uses different ciphertext");

        check(
            receiver.open(second, recovered) &&
            recovered == message &&
            receiver.next_sequence() == 2,
            "Ordered authenticated records accepted");

        check(
            !receiver.open(first, recovered) &&
            !receiver.active(),
            "Replayed record closes receiving channel");

        Channel unordered{
            make_key(0x41),
            Direction::relay_to_boundary
        };

        check(
            !unordered.open(second, recovered) &&
            !unordered.active(),
            "Out-of-order record rejected");

        Channel modified_receiver{
            make_key(0x41),
            Direction::relay_to_boundary
        };

        auto modified = first;
        modified.encrypted.ciphertext[0] ^= 1;

        check(
            !modified_receiver.open(modified, recovered) &&
            !modified_receiver.active(),
            "Modified ciphertext rejected");

        Channel tag_receiver{
            make_key(0x41),
            Direction::relay_to_boundary
        };

        modified = first;
        modified.encrypted.tag[0] ^= 1;

        check(
            !tag_receiver.open(modified, recovered),
            "Modified authentication tag rejected");

        Channel wrong_key{
            make_key(0x42),
            Direction::relay_to_boundary
        };

        check(
            !wrong_key.open(first, recovered),
            "Incorrect traffic key rejected");

        Channel wrong_direction{
            make_key(0x41),
            Direction::boundary_to_relay
        };

        check(
            !wrong_direction.open(first, recovered),
            "Cross-direction record substitution rejected");

        Channel reverse_sender{
            make_key(0x42),
            Direction::boundary_to_relay
        };

        Channel reverse_receiver{
            make_key(0x42),
            Direction::boundary_to_relay
        };

        ctl::NativeBoundaryRecord reverse{};

        check(
            reverse_sender.seal(message, reverse) &&
            reverse_receiver.open(reverse, recovered) &&
            recovered == message,
            "Independent reverse transport records accepted");

        check(
            !sender.open(first, recovered) &&
            !sender.active(),
            "Sending channel cannot become receiving channel");

        Channel oversized{
            make_key(0x41),
            Direction::relay_to_boundary
        };

        std::vector<std::uint8_t> large(
            Channel::max_plaintext + 1, 0x41);

        check(
            !oversized.seal(large, first) &&
            !oversized.active(),
            "Oversized plaintext rejected");

        Channel empty{
            make_key(0x41),
            Direction::relay_to_boundary
        };

        check(
            !empty.seal({}, first),
            "Empty boundary record rejected");

        Channel missing{
            make_key(0),
            Direction::relay_to_boundary
        };

        check(
            !missing.active(),
            "Missing record key rejected");

        Channel retired{
            make_key(0x41),
            Direction::relay_to_boundary
        };

        retired.close();

        check(
            !retired.seal(message, first),
            "Retired record channel cannot encrypt");

        check(
            !receiver.open(second, recovered),
            "Failed receiving channel cannot resume");

        OPENSSL_cleanse(
            recovered.data(), recovered.size());
    }

    std::cout << "\nPassed: " << passed
              << "\nFailed: " << failed << '\n';

    return failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
