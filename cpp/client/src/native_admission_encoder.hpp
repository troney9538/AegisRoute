#pragma once

#include <aegis/control/native_admission_envelope.hpp>
#include <aegis/control/native_terminal_admission.hpp>

#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

namespace aegis::client {

// The allocation and initiator authorization must
// originate from the authorized control plane.
//
// Private identity keys are borrowed for signing;
// this function does not retain or copy them.

[[nodiscard]] inline bool build_native_admission(
    const control::SignedNativeAllocationContext& allocation,
    const control::NativeInitiatorBinding& initiator,
    const control::NativeRelayTrustContext& trusted,
    std::string_view expected_initiator_id,
    const crypto::HybridPublicKeys& expected_initiator_keys,
    std::string_view expected_relay_id,
    std::uint64_t circuit_id,
    std::span<const std::uint8_t> handshake_request,
    const crypto::Ed25519PrivateKey& identity_ed25519,
    const crypto::MlDsa65PrivateKey& identity_ml_dsa,
    std::uint64_t now,
    std::vector<std::uint8_t>& output)
{
    const auto& binding = allocation.expected_binding;

    if (circuit_id == 0 ||
        expected_relay_id.empty() ||
        expected_initiator_id.empty() ||
        binding.circuit_id != circuit_id ||
        binding.relay_id != expected_relay_id ||
        handshake_request.empty() ||
        handshake_request.size() >
            control::max_native_handshake_request_size ||
        !control::VerifiedNativeAllocationContext::verify(
            allocation, trusted, now)) {
        return false;
    }

    control::NativeHandshakeEnvelope handshake{};

    handshake.request.assign(
        handshake_request.begin(),
        handshake_request.end());

    if (!control::sign_native_peer_proof(
            binding,
            handshake.request,
            identity_ed25519,
            identity_ml_dsa,
            handshake.signature)) {
        return false;
    }

    control::NativeAdmissionEnvelope envelope{};

    if (!control::encode_signed_native_allocation(
            allocation, envelope.allocation) ||
        !control::encode_native_initiator_wire(
            initiator, envelope.initiator) ||
        !control::encode_native_handshake(
            handshake, envelope.handshake)) {
        return false;
    }

    // Independently validate the completed envelope
    // before allowing it onto the transport.

    if (!control::verify_native_admission(
            envelope,
            trusted,
            expected_initiator_id,
            expected_initiator_keys,
            circuit_id,
            now)) {
        return false;
    }

    return control::encode_native_admission(
        envelope, output);
}


// Terminal admission uses the existing AGTA1 codec and independent
// Controller authorization, ownership, and initiator possession checks.
// This helper borrows only the initiator's signing keys.
[[nodiscard]] inline bool build_native_terminal_admission(
    const control::SignedNativeTerminalAuthorization& authorization,
    const control::NativeTerminalInitiatorBinding& ownership,
    const control::NativeTerminalTrustContext& trusted,
    std::string_view expected_initiator_id,
    const crypto::HybridPublicKeys& expected_initiator_keys,
    std::string_view expected_relay_id,
    std::uint64_t circuit_id,
    control::ExtensionGrantDirection direction,
    std::span<const std::uint8_t> handshake_request,
    const crypto::Ed25519PrivateKey& identity_ed25519,
    const crypto::MlDsa65PrivateKey& identity_ml_dsa,
    std::uint64_t now,
    std::vector<std::uint8_t>& output)
{
    if (expected_relay_id.empty() ||
        authorization.binding.relay_id != expected_relay_id ||
        trusted.relay.relay_id != expected_relay_id ||
        handshake_request.empty() ||
        handshake_request.size() >
            control::max_native_handshake_request_size ||
        !control::verify_native_terminal_initiator_binding(
            ownership, authorization, trusted, circuit_id, direction,
            expected_initiator_id, expected_initiator_keys, now)) {
        return false;
    }

    control::NativeTerminalAdmission candidate{};
    candidate.authorization = authorization;
    candidate.ownership = ownership;
    candidate.handshake.request.assign(
        handshake_request.begin(), handshake_request.end());

    if (!control::sign_native_terminal_peer_proof(
            authorization.binding,
            expected_initiator_id,
            candidate.handshake.request,
            identity_ed25519,
            identity_ml_dsa,
            candidate.handshake.signature)) {
        return false;
    }

    std::vector<std::uint8_t> wire{};
    control::NativeTerminalAdmission verified{};

    if (!control::encode_native_terminal_admission(candidate, wire) ||
        !control::verify_native_terminal_admission(
            wire, trusted, circuit_id, direction,
            expected_initiator_id, expected_initiator_keys,
            now, verified)) {
        return false;
    }

    output = std::move(wire);
    return true;
}

} // namespace aegis::client
