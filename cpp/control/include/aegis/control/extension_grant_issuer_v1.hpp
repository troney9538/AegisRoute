#pragma once

#include <aegis/control/extension_grant_v1.hpp>
#include <aegis/control/route_evaluation_service.hpp>

#include <chrono>
#include <cstddef>
#include <utility>
#include <vector>

namespace aegis::control {

// The binding comes from operator configuration in the isolated fixture.
// Its address and port identify the authorized circuit endpoint.
[[nodiscard]] inline bool issue_lab_extension_grant_v1(
    const RouteEvaluationService& policy,
    const RouteCandidate& route,
    std::size_t hop,
    const ExtensionGrantV1& configured_binding,
    const crypto::Ed25519PrivateKey& ed25519,
    const crypto::MlDsa65PrivateKey& ml_dsa,
    std::vector<std::uint8_t>& output)
{
    if (hop >= route.relay_ids.size() ||
        route.relay_ids.size() - hop < 2 ||
        configured_binding.inventory_generation != policy.inventory_generation() ||
        route.relay_ids[hop] != configured_binding.relay_id ||
        route.relay_ids[hop + 1] != configured_binding.next_relay_id) {
        return false;
    }

    const auto* relay = policy.directory().find(configured_binding.relay_id);
    const auto* next = policy.directory().find(configured_binding.next_relay_id);
    if (relay == nullptr || next == nullptr ||
        relay->instance_id != configured_binding.relay_instance_id ||
        next->instance_id != configured_binding.next_relay_instance_id ||
        !policy.evaluate(route, std::chrono::steady_clock::now(),
                         std::chrono::seconds{30},
                         RouteOperatingMode::normal).approved()) {
        return false;
    }

    const auto now = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    if (now <= 0) {
        return false;
    }

    SignedExtensionGrantV1 token{};
    token.grant = configured_binding;
    token.grant.expires_at_unix_seconds = static_cast<std::uint64_t>(now) + 15;

    std::vector<std::uint8_t> wire{};
    if (!sign_extension_grant_v1(token.grant, ed25519, ml_dsa, token.signature) ||
        !encode_signed_extension_grant_v1(token, wire)) {
        return false;
    }

    output = std::move(wire);
    return true;
}

} // namespace aegis::control
