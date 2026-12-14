#pragma once

#include <aegis/control/native_terminal_wire.hpp>

#include <span>
#include <string_view>
#include <vector>

namespace aegis::control {

[[nodiscard]] inline bool encode_native_terminal_peer_proof(
    const NativeTerminalBinding& binding,
    std::string_view initiator_id,
    std::span<const std::uint8_t> request,
    std::vector<std::uint8_t>& output)
{
    if (initiator_id.empty() ||
        initiator_id.size() > 128 ||
        request.empty() ||
        request.size() > 65536) {
        return false;
    }

    for (unsigned char ch : initiator_id) {
        if (ch < 33 || ch > 126) {
            return false;
        }
    }

    std::vector<std::uint8_t> terminal{};

    if (!encode_native_terminal_binding(
            binding, terminal)) {
        return false;
    }

    constexpr std::string_view domain{
        "AegisRoute/NativeTerminalInitiatorProof/v1"
    };

    std::vector<std::uint8_t> bytes(
        domain.begin(), domain.end());

    bytes.push_back(0);

    const auto append_length =
        [&](std::size_t size) {
            const auto n =
                static_cast<std::uint32_t>(size);

            for (int shift = 24; shift >= 0; shift -= 8) {
                bytes.push_back(
                    static_cast<std::uint8_t>(n >> shift));
            }
        };

    append_length(terminal.size());

    bytes.insert(
        bytes.end(),
        terminal.begin(),
        terminal.end());

    append_length(initiator_id.size());

    bytes.insert(
        bytes.end(),
        initiator_id.begin(),
        initiator_id.end());

    append_length(request.size());

    bytes.insert(
        bytes.end(),
        request.begin(),
        request.end());

    output = std::move(bytes);
    return true;
}

[[nodiscard]] inline bool sign_native_terminal_peer_proof(
    const NativeTerminalBinding& binding,
    std::string_view initiator_id,
    std::span<const std::uint8_t> request,
    const crypto::Ed25519PrivateKey& ed25519,
    const crypto::MlDsa65PrivateKey& ml_dsa,
    crypto::HybridSignature& output)
{
    std::vector<std::uint8_t> bytes{};

    if (!encode_native_terminal_peer_proof(
            binding,
            initiator_id,
            request,
            bytes)) {
        return false;
    }

    crypto::HybridSignature candidate{};

    if (!crypto::hybrid_sign(
            ed25519,
            ml_dsa,
            bytes,
            candidate)) {
        return false;
    }

    output = std::move(candidate);
    return true;
}

// Identity and keys must be independently resolved.
// Successful proof verification does not itself establish
// session ownership or consume the circuit replay record.

[[nodiscard]] inline bool verify_native_terminal_peer_proof(
    const SignedNativeTerminalAuthorization& authorization,
    const NativeTerminalTrustContext& trusted,
    std::uint64_t expected_circuit_id,
    ExtensionGrantDirection expected_direction,
    std::string_view expected_initiator_id,
    const crypto::HybridPublicKeys& trusted_peer_keys,
    std::span<const std::uint8_t> request,
    const crypto::HybridSignature& signature,
    std::uint64_t now)
{
    if (!verify_native_terminal_authorization(
            authorization,
            trusted,
            expected_circuit_id,
            expected_direction,
            now)) {
        return false;
    }

    std::vector<std::uint8_t> bytes{};

    return encode_native_terminal_peer_proof(
               authorization.binding,
               expected_initiator_id,
               request,
               bytes) &&
           crypto::hybrid_verify(
               trusted_peer_keys,
               bytes,
               signature);
}

} // namespace aegis::control
