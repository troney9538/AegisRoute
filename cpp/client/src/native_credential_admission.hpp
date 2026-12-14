#pragma once

#include "native_admission_encoder.hpp"
#include "native_client_establishment.hpp"
#include <aegis/control/native_credential_set.hpp>

namespace aegis::client {

// Session-envelope verification is mandatory before constructing a plan.
// A received set must never supply its own expected session or Trust.
[[nodiscard]] inline bool build_native_credential_plan(
    const control::NativeCredentialSet& credentials,
    std::string_view expected_session,
    std::string_view expected_initiator,
    const crypto::HybridPublicKeys& initiator_keys,
    control::ExtensionGrantDirection direction,
    std::span<const control::NativeRelayTrustContext> trusted,
    const control::NativeTerminalTrustContext& terminal_trust,
    std::uint64_t now,
    std::vector<NativeClientHopPlan>& output)
{
    if (!control::verify_native_credential_set(
            credentials, expected_session, expected_initiator,
            initiator_keys, direction, trusted, terminal_trust, now)) {
        return false;
    }

    std::vector<NativeClientHopPlan> plan{};
    for (std::size_t i = 0; i < trusted.size(); ++i) {
        NativeClientHopPlan hop{};
        hop.relay_id = trusted[i].relay_id;
        hop.terminal = i + 1 == trusted.size();
        hop.circuit_id = hop.terminal
            ? credentials.terminal.binding.circuit_id
            : credentials.intermediates[i]
                  .allocation.expected_binding.circuit_id;

        if (i != 0 &&
            !control::encode_signed_extension_grant_v1(
                credentials.intermediates[i - 1].grant,
                hop.incoming_grant)) {
            return false;
        }
        plan.push_back(std::move(hop));
    }

    if (!valid_native_client_plan(plan))
        return false;
    output = std::move(plan);
    return true;
}

[[nodiscard]] inline bool build_native_credential_admission(
    const control::NativeCredentialSet& credentials,
    std::string_view expected_session,
    std::string_view expected_initiator,
    const crypto::HybridPublicKeys& initiator_keys,
    control::ExtensionGrantDirection direction,
    std::span<const control::NativeRelayTrustContext> trusted,
    const control::NativeTerminalTrustContext& terminal_trust,
    std::size_t hop,
    std::span<const std::uint8_t> request,
    const crypto::Ed25519PrivateKey& identity_ed,
    const crypto::MlDsa65PrivateKey& identity_pq,
    std::uint64_t now,
    std::vector<std::uint8_t>& output)
{
    if (hop >= trusted.size() ||
        !control::verify_native_credential_set(
            credentials, expected_session, expected_initiator,
            initiator_keys, direction, trusted, terminal_trust, now))
        return false;

    std::vector<std::uint8_t> inner{};
    bool encoded = false;
    if (hop == credentials.intermediates.size()) {
        encoded = build_native_terminal_admission(
            credentials.terminal, credentials.terminal_ownership,
            terminal_trust, expected_initiator, initiator_keys,
            trusted[hop].relay_id,
            credentials.terminal.binding.circuit_id, direction,
            request, identity_ed, identity_pq, now, inner);
    } else {
        const auto& credential = credentials.intermediates[hop];
        encoded = build_native_admission(
            credential.allocation, credential.ownership, trusted[hop],
            expected_initiator, initiator_keys, trusted[hop].relay_id,
            credential.allocation.expected_binding.circuit_id,
            request, identity_ed, identity_pq, now, inner);
    }
    if (!encoded)
        return false;

    control::NativeSessionAdmission admission{};
    admission.certificate = credentials.session_certificates[hop];
    admission.inner = std::move(inner);
    return control::encode_native_session_admission(admission, output);
}

} // namespace aegis::client
