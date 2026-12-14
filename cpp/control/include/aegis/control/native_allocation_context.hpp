#pragma once

#include <aegis/control/native_grant_authorization.hpp>

#include <optional>
#include <string_view>
#include <vector>

namespace aegis::control {

// Distinct from an extension grant. These bytes must be
// signed under the allocation authorization domain.
struct SignedNativeAllocationContext {
    ExtensionGrantV1 expected_binding{};
    crypto::HybridSignature signature{};
};

struct NativeRelayTrustContext {
    std::string issuer_key_id{};
    std::string relay_id{};
    std::string relay_instance_id{};
    std::uint64_t inventory_generation{};
    crypto::HybridPublicKeys allocation_issuer_keys{};
    crypto::HybridPublicKeys grant_issuer_keys{};
};

[[nodiscard]] inline bool encode_native_allocation_context(
    const ExtensionGrantV1& binding,
    std::vector<std::uint8_t>& output)
{
    std::vector<std::uint8_t> body{};

    if (!encode_extension_grant_v1(binding, body)) {
        return false;
    }

    constexpr std::string_view domain{
        "AegisRoute/NativeAllocationContext/v1"
    };

    std::vector<std::uint8_t> bytes(
        domain.begin(), domain.end());

    bytes.push_back(0);
    bytes.insert(bytes.end(), body.begin(), body.end());

    output = std::move(bytes);
    return true;
}

[[nodiscard]] inline bool sign_native_allocation_context(
    const ExtensionGrantV1& binding,
    const crypto::Ed25519PrivateKey& ed25519,
    const crypto::MlDsa65PrivateKey& ml_dsa,
    SignedNativeAllocationContext& output)
{
    std::vector<std::uint8_t> bytes{};

    if (!encode_native_allocation_context(binding, bytes)) {
        return false;
    }

    SignedNativeAllocationContext candidate{};
    candidate.expected_binding = binding;

    if (!crypto::hybrid_sign(
            ed25519, ml_dsa, bytes,
            candidate.signature)) {
        return false;
    }

    output = std::move(candidate);
    return true;
}

// A verified context cannot be constructed directly
// from an incoming extension grant.
class VerifiedNativeAllocationContext {
public:
    [[nodiscard]] static
    std::optional<VerifiedNativeAllocationContext> verify(
        const SignedNativeAllocationContext& signed_context,
        const NativeRelayTrustContext& trusted,
        std::uint64_t now)
    {
        const auto& binding =
            signed_context.expected_binding;

        if (now == 0 ||
            trusted.inventory_generation == 0 ||
            binding.issuer_key_id != trusted.issuer_key_id ||
            binding.relay_id != trusted.relay_id ||
            binding.relay_instance_id !=
                trusted.relay_instance_id ||
            binding.inventory_generation !=
                trusted.inventory_generation ||
            binding.expires_at_unix_seconds <= now ||
            binding.expires_at_unix_seconds - now > 60) {
            return std::nullopt;
        }

        std::vector<std::uint8_t> bytes{};

        if (!encode_native_allocation_context(
                binding, bytes) ||
            !crypto::hybrid_verify(
                trusted.allocation_issuer_keys,
                bytes,
                signed_context.signature)) {
            return std::nullopt;
        }

        return VerifiedNativeAllocationContext{
            binding, trusted.grant_issuer_keys,
            signed_context.signature
        };
    }


    // Revalidate retained authorization against current
    // independently supplied Trust information.
    [[nodiscard]] bool revalidate(
        const NativeRelayTrustContext& trusted,
        std::uint64_t now) const
    {
        SignedNativeAllocationContext retained{};
        retained.expected_binding = binding_;
        retained.signature = allocation_signature_;

        return verify(retained, trusted, now).has_value();
    }

    [[nodiscard]] bool authorize(
        const SignedExtensionGrantV1& grant,
        std::uint64_t incoming_circuit_id,
        std::uint64_t now) const
    {
        if (incoming_circuit_id != binding_.circuit_id ||
            now == 0 ||
            binding_.expires_at_unix_seconds <= now ||
            grant.grant.expires_at_unix_seconds >
                binding_.expires_at_unix_seconds) {
            return false;
        }

        NativeGrantAuthorizationContext context{};

        context.expected_binding = binding_;
        context.pinned_issuer_keys = grant_keys_;
        context.authenticated_allocation = true;

        return authorize_native_extension(
            grant, context, now);
    }

    [[nodiscard]] const ExtensionGrantV1&
    binding() const noexcept
    {
        return binding_;
    }

private:
    VerifiedNativeAllocationContext(
        ExtensionGrantV1 binding,
        crypto::HybridPublicKeys keys,
        crypto::HybridSignature allocation_signature)
        : binding_{std::move(binding)},
          grant_keys_{std::move(keys)},
          allocation_signature_{
              std::move(allocation_signature)}
    {}

    ExtensionGrantV1 binding_{};
    crypto::HybridPublicKeys grant_keys_{};
    crypto::HybridSignature allocation_signature_{};
};

} // namespace aegis::control
