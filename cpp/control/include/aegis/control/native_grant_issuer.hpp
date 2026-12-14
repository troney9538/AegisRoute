#pragma once

#include <aegis/control/adaptive_route_allocator.hpp>
#include <aegis/control/native_grant_authorization.hpp>

#include <chrono>
#include <optional>
#include <limits>
#include <string>

namespace aegis::control {

// Candidate interface. The caller must supply an allocation
// owned by the authenticated Controller/Policy service.
// Directory addresses are candidate endpoints, not proof
// of inter-domain transport reachability.
[[nodiscard]] inline std::optional<ExtensionGrantV1>
derive_native_extension_binding(
    const RouteEvaluationService& policy,
    const AdaptiveRouteSelection& allocation,
    std::size_t hop,
    std::uint64_t circuit_id,
    ExtensionGrantDirection direction,
    const std::string& issuer_key_id,
    bool use_ipv6,
    std::chrono::steady_clock::time_point now,
    std::chrono::milliseconds maximum_age,
    std::uint64_t next_circuit_id = 0,
    RouteOperatingMode mode = RouteOperatingMode::normal)
{
    const auto& route = allocation.route;

    if (circuit_id == 0 ||
        next_circuit_id == circuit_id ||
        issuer_key_id.empty() ||
        maximum_age.count() <= 0 ||
        allocation.inventory_generation == 0 ||
        allocation.inventory_generation !=
            policy.inventory_generation() ||
        hop >= route.relay_ids.size() ||
        route.relay_ids.size() - hop < 2 ||
        (direction != ExtensionGrantDirection::outbound &&
         direction != ExtensionGrantDirection::return_path)) {
        return std::nullopt;
    }

    if (!policy.evaluate(
            route, now, maximum_age,
            mode).approved()) {
        return std::nullopt;
    }

    const auto* relay =
        policy.directory().find(route.relay_ids[hop]);

    const auto* next =
        policy.directory().find(route.relay_ids[hop + 1]);

    if (relay == nullptr ||
        next == nullptr ||
        relay->instance_id.empty() ||
        next->instance_id.empty() ||
        relay->domain == next->domain) {
        return std::nullopt;
    }

    const auto& address =
        use_ipv6 ? next->ipv6_address : next->ipv4_address;

    if (address.empty()) {
        return std::nullopt;
    }

    ExtensionGrantV1 binding{};

    binding.issuer_key_id = issuer_key_id;
    binding.circuit_id = circuit_id;
    binding.next_circuit_id = next_circuit_id;
    binding.direction = direction;
    binding.inventory_generation =
        allocation.inventory_generation;

    binding.relay_id = relay->relay_id;
    binding.relay_instance_id = relay->instance_id;

    binding.next_relay_id = next->relay_id;
    binding.next_relay_instance_id = next->instance_id;

    binding.next_address = address;
    binding.next_port = 7000;

    return binding;
}

[[nodiscard]] inline bool
issue_native_extension_grant(
    const RouteEvaluationService& policy,
    const AdaptiveRouteSelection& allocation,
    std::size_t hop,
    std::uint64_t circuit_id,
    ExtensionGrantDirection direction,
    const std::string& issuer_key_id,
    bool use_ipv6,
    const crypto::Ed25519PrivateKey& ed25519,
    const crypto::MlDsa65PrivateKey& ml_dsa,
    SignedExtensionGrantV1& output,
    std::uint64_t next_circuit_id = 0,
    RouteOperatingMode mode = RouteOperatingMode::normal,
    std::uint64_t signing_deadline = std::numeric_limits<std::uint64_t>::max())
{
    const auto binding = derive_native_extension_binding(
        policy,
        allocation,
        hop,
        circuit_id,
        direction,
        issuer_key_id,
        use_ipv6,
        std::chrono::steady_clock::now(),
        std::chrono::seconds{30},
        next_circuit_id,
        mode);

    if (!binding) {
        return false;
    }

    const auto now =
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now()
                .time_since_epoch()).count();

    if (now <= 0) {
        return false;
    }

    const auto unix_now = static_cast<std::uint64_t>(now);

    if (unix_now >
        std::numeric_limits<std::uint64_t>::max() - 15) {
        return false;
    }

    SignedExtensionGrantV1 candidate{};

    candidate.grant = *binding;
    candidate.grant.expires_at_unix_seconds = std::min(unix_now + 15, signing_deadline);
    if (candidate.grant.expires_at_unix_seconds <= unix_now)
        return false;

    if (!sign_extension_grant_v1(
            candidate.grant,
            ed25519,
            ml_dsa,
            candidate.signature)) {
        return false;
    }

    output = std::move(candidate);
    return true;
}

} // namespace aegis::control
