#pragma once

#include <aegis/control/native_terminal_peer_proof.hpp>

namespace aegis::control {

struct NativeTerminalInitiatorBinding {
    NativeTerminalBinding terminal{};
    std::string initiator_id{};
    crypto::HybridPublicKeys initiator_keys{};
    crypto::HybridSignature signature{};
};

[[nodiscard]] inline bool encode_native_terminal_initiator_binding(
    const NativeTerminalInitiatorBinding& binding,
    std::vector<std::uint8_t>& output)
{
    std::vector<std::uint8_t> terminal{};

    if (!encode_native_terminal_binding(
            binding.terminal, terminal) ||
        binding.initiator_id.empty() ||
        binding.initiator_id.size() > 128) {
        return false;
    }

    for (unsigned char ch : binding.initiator_id) {
        if (ch < 33 || ch > 126) {
            return false;
        }
    }

    constexpr std::string_view domain{
        "AegisRoute/NativeTerminalInitiatorBinding/v1"
    };

    std::vector<std::uint8_t> bytes(
        domain.begin(), domain.end());

    bytes.push_back(0);

    const auto append = [&](const auto& field) {
        const auto size =
            static_cast<std::uint32_t>(field.size());

        for (int shift = 24; shift >= 0; shift -= 8) {
            bytes.push_back(
                static_cast<std::uint8_t>(size >> shift));
        }

        bytes.insert(
            bytes.end(),
            field.begin(),
            field.end());
    };

    append(terminal);
    append(binding.initiator_id);
    append(binding.initiator_keys.ed25519);
    append(binding.initiator_keys.ml_dsa_65);

    output = std::move(bytes);
    return true;
}

[[nodiscard]] inline bool sign_native_terminal_initiator_binding(
    NativeTerminalInitiatorBinding& binding,
    const crypto::Ed25519PrivateKey& issuer_ed,
    const crypto::MlDsa65PrivateKey& issuer_pq)
{
    std::vector<std::uint8_t> bytes{};

    if (!encode_native_terminal_initiator_binding(
            binding, bytes)) {
        return false;
    }

    crypto::HybridSignature signature{};

    if (!crypto::hybrid_sign(
            issuer_ed,
            issuer_pq,
            bytes,
            signature)) {
        return false;
    }

    binding.signature = std::move(signature);
    return true;
}

[[nodiscard]] inline bool verify_native_terminal_initiator_binding(
    const NativeTerminalInitiatorBinding& binding,
    const SignedNativeTerminalAuthorization& authorization,
    const NativeTerminalTrustContext& trusted,
    std::uint64_t circuit_id,
    ExtensionGrantDirection direction,
    std::string_view expected_initiator_id,
    const crypto::HybridPublicKeys& trusted_peer_keys,
    std::uint64_t now)
{
    if (!verify_native_terminal_authorization(
            authorization,
            trusted,
            circuit_id,
            direction,
            now) ||
        binding.initiator_id != expected_initiator_id ||
        binding.initiator_keys.ed25519 !=
            trusted_peer_keys.ed25519 ||
        binding.initiator_keys.ml_dsa_65 !=
            trusted_peer_keys.ml_dsa_65) {
        return false;
    }

    std::vector<std::uint8_t> expected{};
    std::vector<std::uint8_t> supplied{};

    if (!encode_native_terminal_binding(
            authorization.binding, expected) ||
        !encode_native_terminal_binding(
            binding.terminal, supplied) ||
        expected != supplied) {
        return false;
    }

    std::vector<std::uint8_t> bytes{};

    return encode_native_terminal_initiator_binding(
               binding, bytes) &&
           crypto::hybrid_verify(
               trusted.relay.allocation_issuer_keys,
               bytes,
               binding.signature);
}

// Both Controller ownership and initiator possession
// must be authenticated before durable replay consumption.

[[nodiscard]] inline bool verify_bound_terminal_handshake(
    const NativeTerminalInitiatorBinding& binding,
    const SignedNativeTerminalAuthorization& authorization,
    const NativeTerminalTrustContext& trusted,
    std::uint64_t circuit_id,
    ExtensionGrantDirection direction,
    std::string_view expected_initiator_id,
    const crypto::HybridPublicKeys& trusted_peer_keys,
    std::span<const std::uint8_t> request,
    const crypto::HybridSignature& peer_proof,
    std::uint64_t now)
{
    return verify_native_terminal_initiator_binding(
               binding,
               authorization,
               trusted,
               circuit_id,
               direction,
               expected_initiator_id,
               trusted_peer_keys,
               now) &&
           verify_native_terminal_peer_proof(
               authorization,
               trusted,
               circuit_id,
               direction,
               expected_initiator_id,
               trusted_peer_keys,
               request,
               peer_proof,
               now);
}

} // namespace aegis::control
