#include <openssl/rand.h>
#include <aegis/control/native_terminal_initiator_binding.hpp>
#include <aegis/control/native_terminal_wire.hpp>
#pragma once

#include <aegis/control/circuit_epoch_coordinator.hpp>
#include <aegis/control/controller_policy_client.hpp>
#include <aegis/control/native_grant_issuer.hpp>
#include <aegis/control/native_allocation_context.hpp>
#include <aegis/control/native_initiator_binding.hpp>
#include <aegis/control/reserve_route_policy.hpp>
#include <optional>

#include <cstdint>
#include <vector>
#include <map>
#include <set>
#include <string>
#include <utility>

namespace aegis::control {

// Chunk 15A.2: basic route structure validation.
// Policy remains responsible for relay health, domain separation,
// administrative eligibility, and authorization.
[[nodiscard]] inline bool valid_controller_route(
    const std::vector<std::string>& relays)
{
    if (relays.size() < 3 || relays.size() > 4)
        return false;

    for (std::size_t i = 0; i < relays.size(); ++i) {
        if (relays[i].empty() || relays[i].size() > 31)
            return false;

        for (unsigned char c : relays[i]) {
            if (!((c >= 'a' && c <= 'z') ||
                  (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') ||
                  c == '-' || c == '_'))
                return false;
        }

        for (std::size_t j = 0; j < i; ++j) {
            if (relays[i] == relays[j])
                return false;
        }
    }

    return true;
}


enum class CircuitDirection {
    forward,
    return_path
};

class ControllerCircuitLifecycle {
public:
    struct NativeAllocation {
        AdaptiveRouteSelection selection;
        std::uint64_t circuit_id{};

        std::vector<std::uint64_t> hop_circuit_ids{};
        std::optional<ReserveRouteApproval> reserve_approval{};

        [[nodiscard]] RouteOperatingMode operating_mode() const noexcept
        {
            return reserve_approval ? RouteOperatingMode::emergency : RouteOperatingMode::normal;
        }

        [[nodiscard]] bool policy_approved(
            const ControllerPolicyClient& policy, std::uint64_t now) const
        {
            if (!reserve_approval)
                return policy.approve(selection.route.relay_ids);

            if (now == 0 || reserve_approval->expires_at <= now ||
                reserve_approval->inventory_generation != selection.inventory_generation)
                return false;

            const auto current = policy.approve_reserve(
                selection.route.relay_ids, selection.inventory_generation, now);
            return current && current->inventory_generation == reserve_approval->inventory_generation &&
                current->expires_at == reserve_approval->expires_at;
        }

        [[nodiscard]] std::uint64_t cap_expiry(
            std::uint64_t expires_at, std::optional<std::uint64_t> signing_deadline) const noexcept
        {
            if (reserve_approval)
                expires_at = std::min(expires_at, reserve_approval->expires_at);
            return signing_deadline ? std::min(expires_at, *signing_deadline) : expires_at;
        }

        [[nodiscard]] std::uint64_t
        hop_id(std::size_t hop) const noexcept
        {
            return hop < hop_circuit_ids.size()
                ? hop_circuit_ids[hop] : 0;
        }
    };

    // Internal Controller operation. The service boundary
    // must authenticate the requesting session separately.
    [[nodiscard]] bool allocate_native_initial(
        const std::string& session_id,
        CircuitDirection direction,
        std::uint64_t circuit_id,
        const RouteEvaluationService& evaluation,
        const ControllerPolicyClient& policy,
        std::size_t hop_count,
        bool allow_reserve = false)
    {
        if (session_id.empty() || circuit_id == 0 ||
            (direction != CircuitDirection::forward &&
             direction != CircuitDirection::return_path)) {
            return false;
        }

        const Key key{session_id, direction};

        const auto* circuit = find(session_id, direction);

        if (circuit == nullptr ||
            circuit->state() != CircuitSecurityState::pending ||
            native_allocations_.contains(key) ||
            routes_.contains(key) ||
            used_native_circuit_ids_.contains(circuit_id)) {
            return false;
        }

        std::vector<RouteCandidate> occupied;

        for (const auto& [existing_key, route] : routes_) {
            (void)existing_key;
            occupied.push_back(RouteCandidate{route});
        }

        for (const auto& [existing_key, route] : staged_routes_) {
            (void)existing_key;
            occupied.push_back(RouteCandidate{route});
        }

        AdaptiveRouteAllocator allocator{};

        const auto steady_now = std::chrono::steady_clock::now();
        constexpr auto health_age = std::chrono::seconds{30};
        auto selection = allocator.select(
            evaluation,
            steady_now,
            health_age,
            hop_count,
            occupied,
            RouteOperatingMode::normal,
            quarantined_relays_);

        std::optional<ReserveRouteApproval> reserve_approval;
        if (!selection && allow_reserve) {
            selection = allocator.select(
                evaluation, steady_now, health_age, hop_count, occupied,
                RouteOperatingMode::emergency, quarantined_relays_);
            if (!selection ||
                evaluation.evaluate(selection->route, steady_now, health_age).approved())
                return false;

            const auto seconds = std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch()).count();
            if (seconds <= 0)
                return false;
            reserve_approval = policy.approve_reserve(
                selection->route.relay_ids, selection->inventory_generation,
                static_cast<std::uint64_t>(seconds));
            if (!reserve_approval)
                return false;
        }

        if (!selection) {
            return false;
        }

        for (const auto& relay : selection->route.relay_ids) {
            if (relay_quarantined(relay)) {
                return false;
            }
        }

        std::vector<std::uint64_t> hop_ids{circuit_id};

        while (hop_ids.size() <
               selection->route.relay_ids.size()) {

            std::uint64_t candidate{};
            bool accepted = false;

            for (unsigned attempt = 0;
                 attempt < 128; ++attempt) {

                if (RAND_bytes(
                        reinterpret_cast<unsigned char*>(
                            &candidate),
                        sizeof(candidate)) != 1) {
                    return false;
                }

                if (candidate != 0 &&
                    !used_native_circuit_ids_.contains(candidate) &&
                    std::find(
                        hop_ids.begin(),
                        hop_ids.end(),
                        candidate) == hop_ids.end()) {
                    accepted = true;
                    break;
                }
            }

            if (!accepted)
                return false;

            hop_ids.push_back(candidate);
        }

        const auto& route = selection->route.relay_ids;
        const bool bound = reserve_approval
            ? valid_controller_route(route) && bind_route(session_id, direction, route)
            : bind_policy_approved_initial_route(session_id, direction, route, policy);
        if (!bound) {
            return false;
        }

        native_allocations_.emplace(
            key, NativeAllocation{
                *selection, circuit_id, hop_ids, reserve_approval});

        used_native_circuit_ids_.insert(
            hop_ids.begin(), hop_ids.end());

        return true;
    }

    [[nodiscard]] std::optional<NativeAllocation>
    native_allocation(
        const std::string& session_id,
        CircuitDirection direction) const
    {
        const Key key{session_id, direction};

        const auto it = native_allocations_.find(key);

        if (it == native_allocations_.end()) {
            return std::nullopt;
        }

        const auto* circuit = find(session_id, direction);

        if (circuit == nullptr ||
            circuit->state() != CircuitSecurityState::pending) {
            return std::nullopt;
        }

        const auto route = routes_.find(key);

        if (route == routes_.end() ||
            route->second != it->second.selection.route.relay_ids) {
            return std::nullopt;
        }

        for (const auto& relay : route->second) {
            if (relay_quarantined(relay)) {
                return std::nullopt;
            }
        }

        return it->second;
    }

    // Only the retained allocation is used for grant issuance.
    // No caller-supplied route or wire circuit ID is accepted.


    // The caller must resolve the initiator through authenticated
    // Trust state and authorize access to the owning session.
    // Never populate these credentials from an unverified request.
    [[nodiscard]] bool issue_owned_initiator_authorization(
        const std::string& session_id,
        CircuitDirection direction,
        const RouteEvaluationService& evaluation,
        std::size_t hop,
        const std::string& issuer_key_id,
        bool use_ipv6,
        const std::string& trusted_initiator_id,
        const crypto::HybridPublicKeys& trusted_initiator_keys,
        const crypto::Ed25519PrivateKey& allocation_ed25519,
        const crypto::MlDsa65PrivateKey& allocation_ml_dsa,
        SignedNativeAllocationContext& allocation_output,
        NativeInitiatorBinding& initiator_output,
        std::optional<std::uint64_t> signing_deadline = std::nullopt) const
    {
        SignedNativeAllocationContext allocation_context{};

        if (!issue_owned_allocation_context(
                session_id,
                direction,
                evaluation,
                hop,
                issuer_key_id,
                use_ipv6,
                allocation_ed25519,
                allocation_ml_dsa,
                allocation_context,
                signing_deadline)) {
            return false;
        }

        NativeInitiatorBinding initiator{};

        initiator.allocation =
            allocation_context.expected_binding;

        initiator.initiator_id =
            trusted_initiator_id;

        initiator.initiator_keys =
            trusted_initiator_keys;

        if (!sign_native_initiator_binding(
                initiator,
                allocation_ed25519,
                allocation_ml_dsa)) {
            return false;
        }

        allocation_output = std::move(allocation_context);
        initiator_output = std::move(initiator);

        return true;
    }


    // Boundary information must originate from an independently
    // authenticated Directory/Trust topology record.
    // Never populate it from an untrusted circuit request.


    // The service caller must authenticate session ownership
    // and resolve the initiator from authoritative Trust.
    // Never obtain trusted credentials from request payloads.

    [[nodiscard]] bool issue_owned_terminal_initiator(
        const std::string& session_id,
        CircuitDirection direction,
        const RouteEvaluationService& evaluation,
        std::size_t hop,
        const NativeTerminalTrustContext& boundary_context,
        std::string_view trusted_initiator_id,
        const crypto::HybridPublicKeys& trusted_initiator_keys,
        const crypto::Ed25519PrivateKey& allocation_ed25519,
        const crypto::MlDsa65PrivateKey& allocation_ml_dsa,
        SignedNativeTerminalAuthorization& authorization,
        NativeTerminalInitiatorBinding& ownership,
        std::optional<std::uint64_t> signing_deadline = std::nullopt) const
    {
        SignedNativeTerminalAuthorization candidate_auth{};

        if (!issue_owned_terminal_authorization(
                session_id,
                direction,
                evaluation,
                hop,
                boundary_context,
                allocation_ed25519,
                allocation_ml_dsa,
                candidate_auth,
                signing_deadline)) {
            return false;
        }

        NativeTerminalInitiatorBinding candidate_owner{};

        candidate_owner.terminal =
            candidate_auth.binding;

        candidate_owner.initiator_id =
            std::string(trusted_initiator_id);

        candidate_owner.initiator_keys =
            trusted_initiator_keys;

        if (!sign_native_terminal_initiator_binding(
                candidate_owner,
                allocation_ed25519,
                allocation_ml_dsa)) {
            return false;
        }

        const auto seconds =
            std::chrono::duration_cast<
                std::chrono::seconds>(
                    std::chrono::system_clock::now()
                        .time_since_epoch()).count();

        if (seconds <= 0) {
            return false;
        }

        const auto allocation =
            native_allocation(session_id, direction);

        if (!allocation ||
            allocation->hop_id(
                allocation->hop_circuit_ids.size() - 1) !=
                candidate_auth.binding.circuit_id) {
            return false;
        }

        const auto expected_direction =
            direction == CircuitDirection::forward
                ? ExtensionGrantDirection::outbound
                : ExtensionGrantDirection::return_path;

        if (!verify_native_terminal_initiator_binding(
                candidate_owner,
                candidate_auth,
                boundary_context,
                allocation->hop_id(
                    allocation->hop_circuit_ids.size() - 1),
                expected_direction,
                trusted_initiator_id,
                trusted_initiator_keys,
                static_cast<std::uint64_t>(seconds))) {
            return false;
        }

        authorization = std::move(candidate_auth);
        ownership = std::move(candidate_owner);

        return true;
    }

    [[nodiscard]] bool issue_owned_terminal_authorization(
        const std::string& session_id,
        CircuitDirection direction,
        const RouteEvaluationService& evaluation,
        std::size_t hop,
        const NativeTerminalTrustContext& boundary_context,
        const crypto::Ed25519PrivateKey& allocation_ed25519,
        const crypto::MlDsa65PrivateKey& allocation_ml_dsa,
        SignedNativeTerminalAuthorization& output,
        std::optional<std::uint64_t> signing_deadline = std::nullopt) const
    {
        if (direction != CircuitDirection::forward &&
            direction != CircuitDirection::return_path) {
            return false;
        }

        const auto allocation =
            native_allocation(session_id, direction);

        if (!allocation) {
            return false;
        }

        const auto& selection = allocation->selection;
        const auto& route = selection.route;

        // Only the actual last relay of the owned route
        // may receive terminal authorization.

        if (route.relay_ids.empty() ||
            hop >= route.relay_ids.size() ||
            hop != route.relay_ids.size() - 1 ||
            selection.inventory_generation == 0 ||
            selection.inventory_generation !=
                evaluation.inventory_generation()) {
            return false;
        }

        const auto steady_now =
            std::chrono::steady_clock::now();

        if (!evaluation.evaluate(
                route,
                steady_now,
                std::chrono::seconds{30},
                allocation->operating_mode()).approved()) {
            return false;
        }

        const auto* relay =
            evaluation.directory().find(
                route.relay_ids[hop]);

        if (relay == nullptr ||
            relay->instance_id.empty()) {
            return false;
        }

        const auto& trusted = boundary_context.relay;

        if (trusted.inventory_generation !=
                selection.inventory_generation ||
            trusted.relay_id != relay->relay_id ||
            trusted.relay_instance_id !=
                relay->instance_id ||
            trusted.issuer_key_id.empty()) {
            return false;
        }

        const auto expected_boundary =
            direction == CircuitDirection::forward
                ? NativeBoundary::exit
                : NativeBoundary::edge;

        if (boundary_context.boundary !=
                expected_boundary) {
            return false;
        }

        const auto seconds =
            std::chrono::duration_cast<
                std::chrono::seconds>(
                    std::chrono::system_clock::now()
                        .time_since_epoch()).count();

        if (seconds <= 0) {
            return false;
        }

        const auto now =
            static_cast<std::uint64_t>(seconds);

        if (now >
            std::numeric_limits<std::uint64_t>::max()
                - 60) {
            return false;
        }

        NativeTerminalBinding binding{};

        binding.issuer_key_id =
            trusted.issuer_key_id;

        binding.circuit_id =
            allocation->hop_id(
                allocation->hop_circuit_ids.size() - 1);

        binding.direction =
            direction == CircuitDirection::forward
                ? ExtensionGrantDirection::outbound
                : ExtensionGrantDirection::return_path;

        binding.inventory_generation =
            selection.inventory_generation;

        binding.relay_id = relay->relay_id;
        binding.relay_instance_id = relay->instance_id;

        binding.boundary = expected_boundary;

        binding.boundary_id =
            boundary_context.boundary_id;

        binding.boundary_instance_id =
            boundary_context.boundary_instance_id;

        binding.boundary_address =
            boundary_context.boundary_address;

        binding.boundary_port =
            boundary_context.boundary_port;

        binding.expires_at_unix_seconds = allocation->cap_expiry(now + 60, signing_deadline);
        if (binding.expires_at_unix_seconds <= now)
            return false;

        SignedNativeTerminalAuthorization candidate{};

        if (!sign_native_terminal_authorization(
                binding,
                allocation_ed25519,
                allocation_ml_dsa,
                candidate)) {
            return false;
        }

        // Verify against the independently supplied
        // trusted issuer before releasing authorization.

        if (!verify_native_terminal_authorization(
                candidate,
                boundary_context,
                binding.circuit_id,
                binding.direction,
                now)) {
            return false;
        }

        output = std::move(candidate);

        return true;
    }

    [[nodiscard]] bool issue_owned_allocation_context(
        const std::string& session_id,
        CircuitDirection direction,
        const RouteEvaluationService& evaluation,
        std::size_t hop,
        const std::string& issuer_key_id,
        bool use_ipv6,
        const crypto::Ed25519PrivateKey& allocation_ed25519,
        const crypto::MlDsa65PrivateKey& allocation_ml_dsa,
        SignedNativeAllocationContext& output,
        std::optional<std::uint64_t> signing_deadline = std::nullopt) const
    {
        const auto allocation =
            native_allocation(session_id, direction);

        if (!allocation) {
            return false;
        }

        if (direction != CircuitDirection::forward &&
            direction != CircuitDirection::return_path) {
            return false;
        }

        const auto grant_direction =
            direction == CircuitDirection::forward
                ? ExtensionGrantDirection::outbound
                : ExtensionGrantDirection::return_path;

        auto binding = derive_native_extension_binding(
            evaluation,
            allocation->selection,
            hop,
            allocation->hop_id(hop),
            grant_direction,
            issuer_key_id,
            use_ipv6,
            std::chrono::steady_clock::now(),
            std::chrono::seconds{30},
            allocation->hop_id(hop + 1),
            allocation->operating_mode());

        if (!binding) {
            return false;
        }

        const auto seconds =
            std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now()
                    .time_since_epoch()).count();

        if (seconds <= 0) {
            return false;
        }

        const auto now = static_cast<std::uint64_t>(seconds);

        if (now >
            std::numeric_limits<std::uint64_t>::max() - 60) {
            return false;
        }

        binding->expires_at_unix_seconds = allocation->cap_expiry(now + 60, signing_deadline);
        if (binding->expires_at_unix_seconds <= now)
            return false;

        return sign_native_allocation_context(
            *binding,
            allocation_ed25519,
            allocation_ml_dsa,
            output);
    }

    [[nodiscard]] bool issue_owned_native_grant(
        const std::string& session_id,
        CircuitDirection direction,
        const RouteEvaluationService& evaluation,
        std::size_t hop,
        const std::string& issuer_key_id,
        bool use_ipv6,
        const crypto::Ed25519PrivateKey& ed25519,
        const crypto::MlDsa65PrivateKey& ml_dsa,
        SignedExtensionGrantV1& output,
        std::optional<std::uint64_t> signing_deadline = std::nullopt) const
    {
        const auto allocation =
            native_allocation(session_id, direction);

        if (!allocation) {
            return false;
        }

        const auto grant_direction =
            direction == CircuitDirection::forward
                ? ExtensionGrantDirection::outbound
                : ExtensionGrantDirection::return_path;

        return issue_native_extension_grant(
            evaluation,
            allocation->selection,
            hop,
            allocation->hop_id(hop),
            grant_direction,
            issuer_key_id,
            use_ipv6,
            ed25519,
            ml_dsa,
            output,
            allocation->hop_id(hop + 1),
            allocation->operating_mode(),
            allocation->cap_expiry(std::numeric_limits<std::uint64_t>::max(), signing_deadline));
    }

    [[nodiscard]] bool create(
        const std::string& session_id,
        CircuitDirection direction)
    {
        if (session_id.empty()) {
            return false;
        }

        const Key key{session_id, direction};

        return circuits_.try_emplace(
            key,
            session_id +
                (direction == CircuitDirection::forward
                    ? ":forward"
                    : ":return")
        ).second;
    }

    // 13W: enforce route authorization before initial activation.
    // Remove only an unallocated pending enrollment. Allocated/active route
    // state and replay tombstones are never discarded through this operation.
    [[nodiscard]] bool discard_unallocated_pending(
        const std::string& session_id, CircuitDirection direction)
    {
        const Key key{session_id, direction};
        const auto found = circuits_.find(key);
        if (found == circuits_.end() ||
            found->second.state() != CircuitSecurityState::pending ||
            native_allocations_.contains(key) || routes_.contains(key) || staged_routes_.contains(key))
            return false;
        circuits_.erase(found);
        return true;
    }

    // Expired enrollment may release an allocation that has never activated.
    // Circuit IDs remain reserved so later enrollments cannot reuse them.
    [[nodiscard]] bool retire_unactivated_native_allocation(
        const std::string& session_id, CircuitDirection direction)
    {
        const Key key{session_id, direction};
        const auto circuit = circuits_.find(key);
        const auto allocation = native_allocations_.find(key);
        const auto route = routes_.find(key);
        if (circuit == circuits_.end() || allocation == native_allocations_.end() ||
            route == routes_.end() || circuit->second.state() != CircuitSecurityState::pending ||
            staged_routes_.contains(key) || route->second != allocation->second.selection.route.relay_ids)
            return false;
        native_allocations_.erase(allocation); routes_.erase(route); circuits_.erase(circuit);
        return true;
    }

    // 13W: enforce route authorization before initial activation.
    // 13Y_POLICY_ENFORCED
    [[nodiscard]] CircuitTransitionResult activate_initial(
        const std::string& session_id,
        CircuitDirection direction,
        const ControllerPolicyClient& policy,
        bool route_verified,
        bool crypto_verified)
    {
        auto* circuit = find_mutable(session_id, direction);

        if (circuit == nullptr) {
            return CircuitTransitionResult::invalid_circuit;
        }

        const Key key{session_id, direction};
        const auto route = routes_.find(key);

        if (route == routes_.end() ||
            !valid_controller_route(route->second)) {
            return CircuitTransitionResult::verification_required;
        }

        for (const auto& relay : route->second) {
            if (quarantined_relays_.contains(relay)) {
                return CircuitTransitionResult::verification_required;
            }
        }

        if (!policy.approve(route->second)) {
            return CircuitTransitionResult::verification_required;
        }

        return circuit->activate_initial(
            route_verified, crypto_verified);
    }

    [[nodiscard]] CircuitTransitionResult quarantine(
        const std::string& session_id,
        CircuitDirection direction)
    {
        auto* circuit = find_mutable(session_id, direction);

        if (circuit == nullptr) {
            return CircuitTransitionResult::invalid_circuit;
        }

        const auto result = circuit->quarantine();
        if (result == CircuitTransitionResult::applied) {
            staged_routes_.erase(Key{session_id, direction});
        }
        return result;
    }

    [[nodiscard]] CircuitTransitionResult begin_replacement(
        const std::string& session_id,
        CircuitDirection direction)
    {
        auto* circuit = find_mutable(session_id, direction);

        if (circuit == nullptr) {
            return CircuitTransitionResult::invalid_circuit;
        }

        return circuit->begin_replacement();
    }

    [[nodiscard]] CircuitTransitionResult route_selected(
        const std::string& session_id,
        CircuitDirection direction,
        const ControllerPolicyClient& policy)
    {
        auto* circuit = find_mutable(session_id, direction);

        if (circuit == nullptr) {
            return CircuitTransitionResult::invalid_circuit;
        }

        const Key key{session_id, direction};
        const auto staged = staged_routes_.find(key);

        if (staged == staged_routes_.end() ||
            !valid_controller_route(staged->second)) {
            return CircuitTransitionResult::verification_required;
        }

        for (const auto& relay : staged->second) {
            if (quarantined_relays_.contains(relay)) {
                return CircuitTransitionResult::verification_required;
            }
        }

        if (!policy.approve(staged->second)) {
            return CircuitTransitionResult::verification_required;
        }

        return circuit->route_selected(true);
    }

    [[nodiscard]] CircuitTransitionResult key_exchange_completed(
        const std::string& session_id,
        CircuitDirection direction,
        bool authenticated,
        bool fresh_keys)
    {
        auto* circuit = find_mutable(session_id, direction);

        if (circuit == nullptr) {
            return CircuitTransitionResult::invalid_circuit;
        }

        const Key key{session_id, direction};
        const auto staged = staged_routes_.find(key);

        if (staged == staged_routes_.end() ||
            !valid_controller_route(staged->second)) {
            return CircuitTransitionResult::verification_required;
        }

        for (const auto& relay : staged->second) {
            if (quarantined_relays_.contains(relay)) {
                return CircuitTransitionResult::verification_required;
            }
        }

        return circuit->key_exchange_completed(
            authenticated, fresh_keys);
    }

    [[nodiscard]] bool stage_replacement_route(
        const std::string& session_id,
        CircuitDirection direction,
        const std::vector<std::string>& relay_ids)
    {
        if (!valid_controller_route(relay_ids))
            return false;

        const auto* circuit = find(session_id, direction);

        if (circuit == nullptr ||
            circuit->state() !=
                CircuitSecurityState::replacement_pending) {
            return false;
        }

        std::set<std::string> unique_ids{};

        for (const auto& relay : relay_ids) {
            if (relay.empty() ||
                !unique_ids.insert(relay).second ||
                quarantined_relays_.contains(relay)) {
                return false;
            }
        }

        const Key key{session_id, direction};

        if (staged_routes_.contains(key)) {
            return false;
        }

        staged_routes_.emplace(key, relay_ids);
        return true;
    }

    [[nodiscard]] CircuitTransitionResult activate_replacement(
        const std::string& session_id,
        CircuitDirection direction,
        const ControllerPolicyClient& policy,
        bool route_verified,
        bool crypto_verified)
    {
        auto* circuit = find_mutable(session_id, direction);

        if (circuit == nullptr) {
            return CircuitTransitionResult::invalid_circuit;
        }

        const Key key{session_id, direction};
        const auto staged = staged_routes_.find(key);

        if (staged == staged_routes_.end() ||
            !valid_controller_route(staged->second)) {
            return CircuitTransitionResult::verification_required;
        }

        for (const auto& relay : staged->second) {
            if (quarantined_relays_.contains(relay)) {
                return CircuitTransitionResult::verification_required;
            }
        }

        if (!policy.approve(staged->second)) {
            return CircuitTransitionResult::verification_required;
        }

        const auto result = circuit->activate_replacement(
            route_verified, crypto_verified);

        if (result == CircuitTransitionResult::applied) {
            routes_[key] = staged->second;
            staged_routes_.erase(staged);
        }

        return result;
    }


    // Route selection is checked against the running Policy service.
    // This does not establish cryptographic authentication.
    [[nodiscard]] bool bind_policy_approved_initial_route(
        const std::string& session_id,
        CircuitDirection direction,
        const std::vector<std::string>& relay_ids,
        const ControllerPolicyClient& policy)
    {
        if (!valid_controller_route(relay_ids))
            return false;

        const auto* circuit = find(session_id, direction);

        if (circuit == nullptr ||
            circuit->state() != CircuitSecurityState::pending ||
            !policy.approve(relay_ids)) {
            return false;
        }

        return bind_route(session_id, direction, relay_ids);
    }

    [[nodiscard]] bool stage_adaptive_replacement_route(
        const std::string& session_id,
        CircuitDirection direction,
        const RouteEvaluationService& evaluation,
        const ControllerPolicyClient& policy,
        std::size_t hop_count)
    {
        const auto* circuit = find(session_id, direction);
        const Key key{session_id, direction};
        if (circuit == nullptr ||
            circuit->state() != CircuitSecurityState::replacement_pending ||
            staged_routes_.contains(key)) {
            return false;
        }

        std::vector<RouteCandidate> occupied;
        for (const auto* routes : {&routes_, &staged_routes_}) {
            for (const auto& entry : *routes) {
                occupied.push_back(RouteCandidate{entry.second});
            }
        }

        const auto selection = AdaptiveRouteAllocator{}.select(
            evaluation,
            std::chrono::steady_clock::now(),
            std::chrono::seconds{30},
            hop_count,
            occupied,
            RouteOperatingMode::normal,
            quarantined_relays_);

        return selection && stage_policy_approved_replacement_route(
            session_id, direction, selection->route.relay_ids, policy);
    }

    [[nodiscard]] bool stage_policy_approved_replacement_route(
        const std::string& session_id,
        CircuitDirection direction,
        const std::vector<std::string>& relay_ids,
        const ControllerPolicyClient& policy)
    {
        if (!valid_controller_route(relay_ids))
            return false;

        const auto* circuit = find(session_id, direction);

        if (circuit == nullptr ||
            circuit->state() !=
                CircuitSecurityState::replacement_pending ||
            !policy.approve(relay_ids)) {
            return false;
        }

        return stage_replacement_route(
            session_id, direction, relay_ids);
    }

    [[nodiscard]] std::size_t quarantine_relay(
        const std::string& relay_id)
    {
        if (relay_id.empty()) {
            return 0;
        }

        quarantined_relays_.insert(relay_id);

        std::set<std::string> affected_sessions{};

        for (const auto* table : {&routes_, &staged_routes_}) {
            for (const auto& [key, route] : *table) {
                for (const auto& relay : route) {
                    if (relay == relay_id) {
                        affected_sessions.insert(key.first);
                        break;
                    }
                }
            }
        }

        std::size_t quarantined = 0;

        for (const auto& session_id : affected_sessions) {
            for (const auto direction : {
                     CircuitDirection::forward,
                     CircuitDirection::return_path}) {

                staged_routes_.erase(Key{session_id, direction});

                auto* circuit = find_mutable(session_id, direction);

                if (circuit != nullptr &&
                    (circuit->state() == CircuitSecurityState::active ||
                     circuit->state() ==
                         CircuitSecurityState::replacement_pending ||
                     circuit->state() ==
                         CircuitSecurityState::rekey_pending ||
                     circuit->state() ==
                         CircuitSecurityState::verification_pending)) {

                    if (circuit->quarantine() ==
                        CircuitTransitionResult::applied) {
                        ++quarantined;
                    }
                }
            }
        }

        return quarantined;
    }

    [[nodiscard]] bool relay_quarantined(
        const std::string& relay_id) const
    {
        return quarantined_relays_.contains(relay_id);
    }

    [[nodiscard]] bool session_traffic_permitted(
        const std::string& session_id) const
    {
        for (const auto direction : {
                 CircuitDirection::forward,
                 CircuitDirection::return_path}) {

            const auto* circuit = find(session_id, direction);

            if (circuit == nullptr ||
                !circuit->traffic_permitted()) {
                return false;
            }

            const auto route = routes_.find(
                Key{session_id, direction});

            if (route == routes_.end()) {
                return false;
            }

            for (const auto& relay : route->second) {
                if (quarantined_relays_.contains(relay)) {
                    return false;
                }
            }
        }

        return true;
    }

    [[nodiscard]] const CircuitEpochCoordinator* find(
        const std::string& session_id,
        CircuitDirection direction) const
    {
        const auto it = circuits_.find(Key{session_id, direction});

        return it == circuits_.end() ? nullptr : &it->second;
    }

private:
    [[nodiscard]] bool bind_route(
        const std::string& session_id,
        CircuitDirection direction,
        const std::vector<std::string>& relay_ids)
    {
        const auto* circuit = find(session_id, direction);

        if (circuit == nullptr ||
            circuit->state() != CircuitSecurityState::pending) {
            return false;
        }

        std::set<std::string> unique_ids{};

        for (const auto& relay : relay_ids) {
            if (relay.empty() ||
                !unique_ids.insert(relay).second ||
                quarantined_relays_.contains(relay)) {
                return false;
            }
        }

        const Key key{session_id, direction};

        if (routes_.contains(key)) {
            return false;
        }

        routes_.emplace(key, relay_ids);
        return true;
    }


    using Key = std::pair<std::string, CircuitDirection>;

    [[nodiscard]] CircuitEpochCoordinator* find_mutable(
        const std::string& session_id,
        CircuitDirection direction)
    {
        const auto it = circuits_.find(Key{session_id, direction});

        return it == circuits_.end() ? nullptr : &it->second;
    }

    std::map<Key, NativeAllocation> native_allocations_{};
    std::set<std::uint64_t> used_native_circuit_ids_{};
    std::map<Key, CircuitEpochCoordinator> circuits_{};
    std::map<Key, std::vector<std::string>> routes_{};
    std::map<Key, std::vector<std::string>> staged_routes_{};
    std::set<std::string> quarantined_relays_{};

};

} // namespace aegis::control
