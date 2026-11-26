#pragma once

#include <aegis/control/circuit_epoch_coordinator.hpp>
#include <aegis/control/controller_policy_client.hpp>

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

        return circuit->quarantine();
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

    std::map<Key, CircuitEpochCoordinator> circuits_{};
    std::map<Key, std::vector<std::string>> routes_{};
    std::map<Key, std::vector<std::string>> staged_routes_{};
    std::set<std::string> quarantined_relays_{};

};

} // namespace aegis::control
