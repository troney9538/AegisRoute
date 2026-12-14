#pragma once

#include "native_credential_admission.hpp"

namespace aegis::client {

// Connects a verified credential set to a complete native establishment
// operation. Private identity keys are borrowed only for this invocation.
// The route operation must not retain admission callbacks.
//
// Remote partial-establishment cleanup remains a transport responsibility.
// Local key ownership is closed on failure or exception.
template<typename EstablishRoute>
[[nodiscard]] bool establish_native_credential_flow(
    const control::NativeCredentialSet& credentials,
    std::string_view expected_session,
    std::string_view expected_initiator,
    const crypto::HybridPublicKeys& initiator_keys,
    control::ExtensionGrantDirection direction,
    std::span<const control::NativeRelayTrustContext> trusted,
    const control::NativeTerminalTrustContext& terminal_trust,
    const crypto::Ed25519PrivateKey& identity_ed,
    const crypto::MlDsa65PrivateKey& identity_pq,
    NativeClientEstablishedCircuit& circuit,
    const EstablishRoute& establish_route)
{
    if (circuit.active())
        return false;

    try {
        std::vector<NativeClientHopPlan> plan{};
        if (!build_native_credential_plan(
                credentials, expected_session, expected_initiator,
                initiator_keys, direction, trusted, terminal_trust,
                control::native_credential_time(), plan))
            return false;

        std::vector<NativeClientAdmission> admissions{};
        admissions.reserve(plan.size());
        for (std::size_t i = 0; i < plan.size(); ++i) {
            admissions.emplace_back(
                [&, i](const std::string& relay,
                       common::CircuitId circuit_id,
                       std::span<const std::uint8_t> request,
                       std::vector<std::uint8_t>& output) {
                    if (relay != plan[i].relay_id ||
                        circuit_id != plan[i].circuit_id)
                        return false;
                    return build_native_credential_admission(
                        credentials, expected_session, expected_initiator,
                        initiator_keys, direction, trusted, terminal_trust,
                        i, request, identity_ed, identity_pq,
                        control::native_credential_time(), output);
                });
        }

        if (!establish_route(
                std::span<const NativeClientHopPlan>{plan},
                std::span<const NativeClientAdmission>{admissions},
                circuit) ||
            !circuit.active() ||
            circuit.data().hop_count() != plan.size()) {
            circuit.data().close();
            return false;
        }
        return true;
    } catch (...) {
        circuit.data().close();
        return false;
    }
}

} // namespace aegis::client
