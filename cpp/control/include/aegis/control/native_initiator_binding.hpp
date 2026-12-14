#pragma once

#include <aegis/control/native_handshake_wire.hpp>

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace aegis::control {

struct NativeInitiatorBinding {
    ExtensionGrantV1 allocation{};
    std::string initiator_id{};
    crypto::HybridPublicKeys initiator_keys{};
    crypto::HybridSignature signature{};
};

[[nodiscard]] inline bool encode_native_initiator_binding(
    const NativeInitiatorBinding& binding,
    std::vector<std::uint8_t>& output)
{
    if (binding.initiator_id.empty() ||
        binding.initiator_id.size() > 128) {
        return false;
    }

    for (unsigned char ch : binding.initiator_id) {
        if (ch < 33 || ch > 126)
            return false;
    }

    std::vector<std::uint8_t> allocation{};

    if (!encode_native_allocation_context(
            binding.allocation, allocation)) {
        return false;
    }

    constexpr std::string_view domain{
        "AegisRoute/NativeInitiatorBinding/v1"
    };

    std::vector<std::uint8_t> bytes(
        domain.begin(), domain.end());

    bytes.push_back(0);

    const auto append_length =
        [&bytes](std::size_t size) {
            const auto n =
                static_cast<std::uint32_t>(size);

            for (int shift = 24;
                 shift >= 0; shift -= 8) {
                bytes.push_back(
                    static_cast<std::uint8_t>(
                        n >> shift));
            }
        };

    append_length(allocation.size());

    bytes.insert(
        bytes.end(),
        allocation.begin(),
        allocation.end());

    append_length(binding.initiator_id.size());

    bytes.insert(
        bytes.end(),
        binding.initiator_id.begin(),
        binding.initiator_id.end());

    bytes.insert(
        bytes.end(),
        binding.initiator_keys.ed25519.begin(),
        binding.initiator_keys.ed25519.end());

    bytes.insert(
        bytes.end(),
        binding.initiator_keys.ml_dsa_65.begin(),
        binding.initiator_keys.ml_dsa_65.end());

    output = std::move(bytes);
    return true;
}

[[nodiscard]] inline bool sign_native_initiator_binding(
    NativeInitiatorBinding& binding,
    const crypto::Ed25519PrivateKey& ed25519,
    const crypto::MlDsa65PrivateKey& ml_dsa)
{
    std::vector<std::uint8_t> bytes{};

    if (!encode_native_initiator_binding(
            binding, bytes)) {
        return false;
    }

    return crypto::hybrid_sign(
        ed25519,
        ml_dsa,
        bytes,
        binding.signature);
}

[[nodiscard]] inline bool verify_native_initiator_binding(
    const NativeInitiatorBinding& binding,
    const ExtensionGrantV1& expected_allocation,
    const NativeRelayTrustContext& trusted,
    std::string_view trusted_initiator_id,
    const crypto::HybridPublicKeys& trusted_initiator_keys,
    std::uint64_t now)
{
    if (now == 0 ||
        binding.allocation.expires_at_unix_seconds <= now ||
        binding.allocation.expires_at_unix_seconds - now > 60 ||
        binding.allocation.issuer_key_id != trusted.issuer_key_id ||
        binding.allocation.relay_id != trusted.relay_id ||
        binding.allocation.relay_instance_id !=
            trusted.relay_instance_id ||
        binding.allocation.inventory_generation !=
            trusted.inventory_generation ||
        binding.initiator_id != trusted_initiator_id ||
        binding.initiator_keys.ed25519 !=
            trusted_initiator_keys.ed25519 ||
        binding.initiator_keys.ml_dsa_65 !=
            trusted_initiator_keys.ml_dsa_65) {
        return false;
    }

    std::vector<std::uint8_t> expected{};
    std::vector<std::uint8_t> actual{};
    std::vector<std::uint8_t> signed_bytes{};

    if (!encode_native_allocation_context(
            expected_allocation, expected) ||
        !encode_native_allocation_context(
            binding.allocation, actual) ||
        expected != actual ||
        !encode_native_initiator_binding(
            binding, signed_bytes)) {
        return false;
    }

    return crypto::hybrid_verify(
        trusted.allocation_issuer_keys,
        signed_bytes,
        binding.signature);
}

} // namespace aegis::control
