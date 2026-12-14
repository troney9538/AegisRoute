#pragma once

#include <aegis/control/relay_inventory_sync.hpp>

#include <aegis/control/route_policy.hpp>

#include <chrono>
#include <utility>

namespace aegis::control {

class RouteEvaluationService {
public:

    [[nodiscard]]
    bool update_health(RelayHealthObservation observation)
    {
        if (const auto* relay = directory().find(observation.relay_id);
            relay != nullptr && relay->instance_id != observation.instance_id) {
            return false;
        }

        return health_.update(std::move(observation));
    }


    [[nodiscard]]
    RouteEvaluation evaluate(
        const RouteCandidate& candidate,
        std::chrono::steady_clock::time_point now,
        std::chrono::milliseconds maximum_age,
        RouteOperatingMode mode = RouteOperatingMode::normal) const
    {
        return policy_.evaluate(
            candidate,
            inventory_.directory(),
            health_,
            now,
            maximum_age,
            mode
        );
    }

    [[nodiscard]]
    const RelayDirectory& directory() const noexcept
    {
        return inventory_.directory();
    }

    [[nodiscard]]
    const RelayHealthRegistry& health() const noexcept
    {
        return health_;
    }


    [[nodiscard]] InventoryApplyResult apply_inventory(
        const RelayInventorySnapshot& snapshot,
        bool authenticated_directory_source)
    {
        return inventory_.apply(
            snapshot,
            authenticated_directory_source);
    }

    [[nodiscard]] std::uint64_t inventory_generation() const noexcept
    {
        return inventory_.generation();
    }

private:
    RelayInventorySync inventory_{};
    RelayHealthRegistry health_{};
    RoutePolicy policy_{};
};

} // namespace aegis::control
