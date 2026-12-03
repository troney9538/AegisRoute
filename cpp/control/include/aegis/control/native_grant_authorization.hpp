#pragma once

#include <cstdint>
#include <string>

#include <aegis/control/extension_grant_v1.hpp>

namespace aegis::control {

// Populated by the authenticated allocation/control-plane
// integration, never directly from an incoming grant.
struct NativeGrantAuthorizationContext {
    ExtensionGrantV1 expected_binding{};
    crypto::HybridPublicKeys pinned_issuer_keys{};
    bool authenticated_allocation{false};
    std::uint64_t maximum_remaining_lifetime_seconds{15};
};

[[nodiscard]] inline bool
authorize_native_extension(
    const SignedExtensionGrantV1& token,
    const NativeGrantAuthorizationContext& context,
    std::uint64_t now_unix_seconds)
{
    if (!context.authenticated_allocation ||
        context.maximum_remaining_lifetime_seconds == 0 ||
        now_unix_seconds == 0) {
        return false;
    }

    const auto& grant = token.grant;
    const auto& expected = context.expected_binding;

    if (expected.issuer_key_id.empty() ||
        expected.relay_id.empty() ||
        expected.relay_instance_id.empty() ||
        expected.next_relay_id.empty() ||
        expected.next_relay_instance_id.empty() ||
        expected.relay_id == expected.next_relay_id ||
        expected.circuit_id == 0 ||
        expected.inventory_generation == 0 ||
        expected.next_address.empty() ||
        expected.next_port == 0) {
        return false;
    }

    if (grant.expires_at_unix_seconds <= now_unix_seconds) {
        return false;
    }

    if (grant.expires_at_unix_seconds - now_unix_seconds >
        context.maximum_remaining_lifetime_seconds) {
        return false;
    }

    return verify_extension_grant_binding_v1(
        grant,
        token.signature,
        context.pinned_issuer_keys,
        expected,
        now_unix_seconds);
}

} // namespace aegis::control
