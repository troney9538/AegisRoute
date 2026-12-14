#pragma once

#include <aegis/control/controller_circuit_lifecycle.hpp>
#include <aegis/control/native_session_admission.hpp>
#include <aegis/control/native_initiator_wire.hpp>
#include <aegis/control/native_terminal_initiator_binding.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <limits>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace aegis::control {

struct NativeIntermediateCredential {
    SignedNativeAllocationContext allocation{};
    NativeInitiatorBinding ownership{};
    SignedExtensionGrantV1 grant{};
};

// Public credentials only. No Controller or initiator private keys.
// This signed assembly is not an authenticated IPC transport.
// The session envelope is verified by the client adapter below;
// existing relay admission envelopes retain their existing wire format.
struct NativeCredentialSet {
    std::string session_id{};
    std::string initiator_id{};
    crypto::HybridPublicKeys initiator_keys{};
    ExtensionGrantDirection direction{};
    std::uint64_t inventory_generation{};
    std::uint64_t expires_at{};
    // Fresh per-delivery challenge; zero only for non-IPC component use.
    std::array<std::uint8_t, 32> delivery_nonce{};
    std::vector<NativeHopSessionCertificate> session_certificates{};
    std::vector<NativeIntermediateCredential> intermediates{};
    SignedNativeTerminalAuthorization terminal{};
    NativeTerminalInitiatorBinding terminal_ownership{};
    crypto::HybridSignature signature{};
};

[[nodiscard]] inline std::uint64_t native_credential_time()
{
    const auto seconds = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    return seconds > 0 ? static_cast<std::uint64_t>(seconds) : 0;
}

[[nodiscard]] inline bool native_credential_identifier(
    std::string_view text)
{
    if (text.empty() || text.size() > 128)
        return false;
    return std::all_of(text.begin(), text.end(), [](unsigned char ch) {
        return ch >= 33 && ch <= 126;
    });
}

[[nodiscard]] inline bool same_native_credential_keys(
    const crypto::HybridPublicKeys& a,
    const crypto::HybridPublicKeys& b)
{
    return a.ed25519 == b.ed25519 &&
           a.ml_dsa_65 == b.ml_dsa_65;
}

[[nodiscard]] inline bool same_native_credential_trust(
    const NativeRelayTrustContext& a,
    const NativeRelayTrustContext& b)
{
    return a.issuer_key_id == b.issuer_key_id &&
           a.relay_id == b.relay_id &&
           a.relay_instance_id == b.relay_instance_id &&
           a.inventory_generation == b.inventory_generation &&
           same_native_credential_keys(
               a.allocation_issuer_keys, b.allocation_issuer_keys) &&
           same_native_credential_keys(
               a.grant_issuer_keys, b.grant_issuer_keys);
}

// Canonical signature input, not an IPC decoder or an admission codec.
// Lengths, field order, all nested signatures, and complete route mappings
// are authenticated. The session association cannot be relabeled.
[[nodiscard]] inline bool encode_native_credential_set_body(
    const NativeCredentialSet& set,
    std::vector<std::uint8_t>& output)
{
    if (!native_credential_identifier(set.session_id) ||
        !native_credential_identifier(set.initiator_id) ||
        (set.direction != ExtensionGrantDirection::outbound &&
         set.direction != ExtensionGrantDirection::return_path) ||
        set.inventory_generation == 0 || set.expires_at == 0 ||
        set.intermediates.size() < 2 ||
        set.intermediates.size() > 3 ||
        set.session_certificates.size() !=
            set.intermediates.size() + 1) {
        return false;
    }

    constexpr std::string_view domain{
        "AegisRoute/NativeCredentialSet/v2"
    };
    std::vector<std::uint8_t> bytes(domain.begin(), domain.end());
    bytes.push_back(0);

    const auto append_u64 = [&](std::uint64_t value) {
        for (int shift = 56; shift >= 0; shift -= 8)
            bytes.push_back(static_cast<std::uint8_t>(value >> shift));
    };
    const auto append = [&](const auto& value) {
        const auto length = static_cast<std::uint32_t>(value.size());
        for (int shift = 24; shift >= 0; shift -= 8)
            bytes.push_back(static_cast<std::uint8_t>(length >> shift));
        bytes.insert(bytes.end(), value.begin(), value.end());
    };

    append(set.session_id);
    append(set.initiator_id);
    append(set.initiator_keys.ed25519);
    append(set.initiator_keys.ml_dsa_65);
    bytes.push_back(static_cast<std::uint8_t>(set.direction));
    append_u64(set.inventory_generation);
    append_u64(set.expires_at);
    append(set.delivery_nonce);
    bytes.push_back(static_cast<std::uint8_t>(set.intermediates.size()));

    for (std::size_t index = 0;
         index < set.intermediates.size(); ++index) {
        const auto& hop = set.intermediates[index];
        std::vector<std::uint8_t> allocation{}, ownership{}, grant{};
        if (!encode_signed_native_allocation(hop.allocation, allocation) ||
            !encode_native_initiator_wire(hop.ownership, ownership) ||
            !encode_signed_extension_grant_v1(hop.grant, grant)) {
            return false;
        }
        append(allocation);
        append(ownership);
        append(grant);
        std::vector<std::uint8_t> certificate{};
        if (!encode_native_session_certificate(
                set.session_certificates[index], certificate))
            return false;
        append(certificate);
    }

    std::vector<std::uint8_t> terminal_certificate{};
    if (!encode_native_session_certificate(
            set.session_certificates.back(), terminal_certificate))
        return false;
    append(terminal_certificate);

    std::vector<std::uint8_t> terminal{}, ownership{};
    if (!encode_native_terminal_wire(set.terminal, terminal) ||
        !encode_native_terminal_initiator_binding(
            set.terminal_ownership, ownership)) {
        return false;
    }
    append(terminal);
    append(ownership);
    append(set.terminal_ownership.signature.ed25519);
    append(set.terminal_ownership.signature.ml_dsa_65);

    if (bytes.size() > 262144)
        return false;

    output = std::move(bytes);
    return true;
}

// Controller-side signing primitive, consistent with the existing
// allocation/ownership signing helpers. Never expose its private-key
// arguments through a client request or credential response.
[[nodiscard]] inline bool sign_native_credential_set(
    NativeCredentialSet& set,
    const crypto::Ed25519PrivateKey& allocation_ed,
    const crypto::MlDsa65PrivateKey& allocation_pq)
{
    if (set.intermediates.size() < 2 || set.intermediates.size() > 3)
        return false;

    auto candidate = set;
    candidate.session_certificates.clear();
    std::set<std::array<std::uint8_t, 32>> references{};

    for (std::size_t i = 0; i <= candidate.intermediates.size(); ++i) {
        std::array<std::uint8_t, 32> digest{};
        const bool terminal = i == candidate.intermediates.size();
        const bool encoded = terminal
            ? native_terminal_session_digest(
                candidate.terminal, candidate.terminal_ownership, digest)
            : native_intermediate_session_digest(
                candidate.intermediates[i].allocation,
                candidate.intermediates[i].ownership, digest);
        const auto expiry = terminal
            ? candidate.terminal.binding.expires_at_unix_seconds
            : candidate.intermediates[i]
                  .allocation.expected_binding.expires_at_unix_seconds;

        NativeHopSessionCertificate certificate{};
        if (!encoded ||
            !issue_native_session_certificate(
                digest, expiry, allocation_ed, allocation_pq, certificate) ||
            !references.insert(certificate.reference).second)
            return false;
        candidate.session_certificates.push_back(std::move(certificate));
    }

    std::vector<std::uint8_t> body{};
    crypto::HybridSignature signature{};
    if (!encode_native_credential_set_body(candidate, body) ||
        !crypto::hybrid_sign(
            allocation_ed, allocation_pq, body, signature))
        return false;
    candidate.signature = std::move(signature);
    set = std::move(candidate);
    return true;
}

// Expected session, initiator, direction, and Trust must originate
// independently from authenticated local state, never from this set.
[[nodiscard]] inline bool verify_native_credential_set(
    const NativeCredentialSet& set,
    std::string_view expected_session,
    std::string_view expected_initiator,
    const crypto::HybridPublicKeys& expected_initiator_keys,
    ExtensionGrantDirection expected_direction,
    std::span<const NativeRelayTrustContext> trusted,
    const NativeTerminalTrustContext& terminal_trust,
    std::uint64_t now)
{
    if (now == 0 ||
        !native_credential_identifier(expected_session) ||
        !native_credential_identifier(expected_initiator) ||
        set.session_id != expected_session ||
        set.initiator_id != expected_initiator ||
        !same_native_credential_keys(
            set.initiator_keys, expected_initiator_keys) ||
        set.direction != expected_direction ||
        (expected_direction != ExtensionGrantDirection::outbound &&
         expected_direction != ExtensionGrantDirection::return_path) ||
        set.intermediates.size() < 2 ||
        set.intermediates.size() > 3 ||
        trusted.size() != set.intermediates.size() + 1 ||
        set.session_certificates.size() != trusted.size() ||
        set.expires_at <= now || set.expires_at - now > 60 ||
        set.inventory_generation == 0 ||
        !same_native_credential_trust(
            trusted.back(), terminal_trust.relay)) {
        return false;
    }

    std::set<std::array<std::uint8_t, 32>> session_references{};
    std::set<std::uint64_t> circuit_ids{};
    std::set<std::string> relay_ids{};

    for (std::size_t i = 0; i < trusted.size(); ++i) {
        const auto& trust = trusted[i];
        const auto id = i < set.intermediates.size()
            ? set.intermediates[i].allocation.expected_binding.circuit_id
            : set.terminal.binding.circuit_id;

        if (id == 0 ||
            trust.inventory_generation != set.inventory_generation ||
            !circuit_ids.insert(id).second ||
            !relay_ids.insert(trust.relay_id).second) {
            return false;
        }

        std::array<std::uint8_t, 32> session_digest{};
        const bool terminal_hop = i == set.intermediates.size();
        const auto expiry = terminal_hop
            ? set.terminal.binding.expires_at_unix_seconds
            : set.intermediates[i]
                  .allocation.expected_binding.expires_at_unix_seconds;
        const bool material = terminal_hop
            ? native_terminal_session_digest(
                set.terminal, set.terminal_ownership, session_digest)
            : native_intermediate_session_digest(
                set.intermediates[i].allocation,
                set.intermediates[i].ownership, session_digest);

        if (!material ||
            !session_references.insert(
                set.session_certificates[i].reference).second ||
            !verify_native_session_certificate(
                set.session_certificates[i], session_digest,
                trust.allocation_issuer_keys, expiry, now))
            return false;

        if (terminal_hop)
            break;

        const auto& hop = set.intermediates[i];
        const auto& binding = hop.allocation.expected_binding;
        const auto next_id = i + 1 < set.intermediates.size()
            ? set.intermediates[i + 1]
                  .allocation.expected_binding.circuit_id
            : set.terminal.binding.circuit_id;

        if (binding.direction != set.direction ||
            binding.next_circuit_id != next_id ||
            binding.next_relay_id != trusted[i + 1].relay_id ||
            binding.next_relay_instance_id !=
                trusted[i + 1].relay_instance_id ||
            hop.grant.grant.next_circuit_id != next_id ||
            set.expires_at > binding.expires_at_unix_seconds ||
            set.expires_at > hop.grant.grant.expires_at_unix_seconds) {
            return false;
        }

        const auto allocation =
            VerifiedNativeAllocationContext::verify(
                hop.allocation, trust, now);

        if (!allocation ||
            !allocation->authorize(hop.grant, id, now) ||
            !verify_native_initiator_binding(
                hop.ownership, binding, trust,
                expected_initiator, expected_initiator_keys, now)) {
            return false;
        }
    }

    if (set.expires_at >
            set.terminal.binding.expires_at_unix_seconds ||
        !verify_native_terminal_initiator_binding(
            set.terminal_ownership, set.terminal, terminal_trust,
            set.terminal.binding.circuit_id, set.direction,
            expected_initiator, expected_initiator_keys, now)) {
        return false;
    }

    std::vector<std::uint8_t> body{};
    return encode_native_credential_set_body(set, body) &&
        crypto::hybrid_verify(
            trusted.front().allocation_issuer_keys,
            body, set.signature);
}

// Internal Controller assembly operation. The service caller must first
// authenticate and authorize the session owner and resolve all Trust
// records independently. This is deliberately not an IPC handler.
[[nodiscard]] inline bool issue_owned_native_credentials(
    const ControllerCircuitLifecycle& controller,
    const std::string& authenticated_session,
    CircuitDirection direction,
    const RouteEvaluationService& evaluation,
    const ControllerPolicyClient& policy,
    std::span<const NativeRelayTrustContext> trusted,
    const NativeTerminalTrustContext& terminal_trust,
    std::string_view authenticated_initiator,
    const crypto::HybridPublicKeys& authenticated_initiator_keys,
    bool use_ipv6,
    const crypto::Ed25519PrivateKey& allocation_ed,
    const crypto::MlDsa65PrivateKey& allocation_pq,
    const crypto::Ed25519PrivateKey& grant_ed,
    const crypto::MlDsa65PrivateKey& grant_pq,
    NativeCredentialSet& output,
    std::optional<std::uint64_t> signing_deadline = std::nullopt)
{
    if (!native_credential_identifier(authenticated_session) ||
        !native_credential_identifier(authenticated_initiator) ||
        (direction != CircuitDirection::forward &&
         direction != CircuitDirection::return_path)) {
        return false;
    }

    const auto allocation =
        controller.native_allocation(authenticated_session, direction);

    if (!allocation)
        return false;

    const auto now = native_credential_time();
    const auto& approval = allocation->reserve_approval;
    if (approval) {
        signing_deadline = std::min(
            signing_deadline.value_or(approval->expires_at), approval->expires_at);
    }
    const auto mode = allocation->operating_mode();
    const auto& route = allocation->selection.route.relay_ids;
    if (now == 0 || (signing_deadline && *signing_deadline <= now) ||
        route.size() < 3 || route.size() > 4 ||
        trusted.size() != route.size() ||
        allocation->hop_circuit_ids.size() != route.size() ||
        allocation->selection.inventory_generation != evaluation.inventory_generation() ||
        !allocation->policy_approved(policy, now) ||
        !evaluation.evaluate(allocation->selection.route, std::chrono::steady_clock::now(),
                             std::chrono::seconds(30), mode).approved()) {
        return false;
    }

    NativeCredentialSet candidate{};
    candidate.session_id = authenticated_session;
    candidate.initiator_id = std::string(authenticated_initiator);
    candidate.initiator_keys = authenticated_initiator_keys;
    candidate.direction = direction == CircuitDirection::forward
        ? ExtensionGrantDirection::outbound
        : ExtensionGrantDirection::return_path;
    candidate.inventory_generation =
        allocation->selection.inventory_generation;
    candidate.expires_at = signing_deadline.value_or(std::numeric_limits<std::uint64_t>::max());

    for (std::size_t i = 0; i < route.size(); ++i) {
        const auto* relay = evaluation.directory().find(route[i]);
        if (relay == nullptr ||
            trusted[i].relay_id != route[i] ||
            trusted[i].relay_instance_id != relay->instance_id ||
            trusted[i].inventory_generation !=
                candidate.inventory_generation) {
            return false;
        }

        if (i + 1 == route.size())
            break;

        NativeIntermediateCredential hop{};
        if (!controller.issue_owned_initiator_authorization(
                authenticated_session, direction, evaluation, i,
                trusted[i].issuer_key_id, use_ipv6,
                candidate.initiator_id, authenticated_initiator_keys,
                allocation_ed, allocation_pq,
                hop.allocation, hop.ownership, signing_deadline) ||
            !controller.issue_owned_native_grant(
                authenticated_session, direction, evaluation, i,
                trusted[i].issuer_key_id, use_ipv6,
                grant_ed, grant_pq, hop.grant, signing_deadline)) {
            return false;
        }
        candidate.expires_at = std::min(
            candidate.expires_at,
            hop.grant.grant.expires_at_unix_seconds);
        candidate.intermediates.push_back(std::move(hop));
    }

    if (!controller.issue_owned_terminal_initiator(
            authenticated_session, direction, evaluation,
            route.size() - 1, terminal_trust,
            authenticated_initiator, authenticated_initiator_keys,
            allocation_ed, allocation_pq,
            candidate.terminal, candidate.terminal_ownership, signing_deadline)) {
        return false;
    }

    candidate.expires_at = std::min(
        candidate.expires_at,
        candidate.terminal.binding.expires_at_unix_seconds);

    // Recheck retained ownership and Policy before releasing any output.
    const auto retained =
        controller.native_allocation(authenticated_session, direction);

    if (!retained ||
        retained->selection.route.relay_ids != route ||
        retained->hop_circuit_ids != allocation->hop_circuit_ids ||
        retained->selection.inventory_generation != candidate.inventory_generation ||
        candidate.inventory_generation != evaluation.inventory_generation() ||
        retained->reserve_approval.has_value() != approval.has_value() ||
        (approval && (retained->reserve_approval->inventory_generation != approval->inventory_generation ||
                      retained->reserve_approval->expires_at != approval->expires_at)) ||
        !retained->policy_approved(policy, native_credential_time()) ||
        !sign_native_credential_set(
            candidate, allocation_ed, allocation_pq) ||
        !verify_native_credential_set(
            candidate, authenticated_session,
            authenticated_initiator, authenticated_initiator_keys,
            candidate.direction, trusted, terminal_trust,
            native_credential_time())) {
        return false;
    }

    output = std::move(candidate);
    return true;
}

} // namespace aegis::control
