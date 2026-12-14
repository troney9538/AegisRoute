#pragma once

#include <aegis/control/route_health.hpp>

#include <chrono>
#include <cstddef>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>

namespace aegis::control {

class RelayHealthRegistry
{
public:
    [[nodiscard]]
    bool update(RelayHealthObservation observation)
    {
        if (observation.relay_id.empty()) {
            return false;
        }

        const auto existing =
            observations_.find(observation.relay_id);

        if (existing != observations_.end()) {
            if (observation.observed_at <=
                existing->second.observed_at) {
                return false;
            }
        }

        const std::string relay_id =
            observation.relay_id;

        observations_.insert_or_assign(
            relay_id,
            std::move(observation)
        );

        return true;
    }

    [[nodiscard]]
    const RelayHealthObservation* find(
        const std::string_view relay_id) const
    {
        const auto iterator =
            observations_.find(std::string(relay_id));

        if (iterator == observations_.end()) {
            return nullptr;
        }

        return &iterator->second;
    }

    [[nodiscard]]
    bool usable(
        const std::string_view relay_id,
        const std::chrono::steady_clock::time_point now,
        const std::chrono::milliseconds maximum_age) const
    {
        const auto* observation = find(relay_id);

        if (observation == nullptr) {
            return false;
        }

        return is_relay_usable(
            *observation,
            now,
            maximum_age
        );
    }

    [[nodiscard]]
    std::size_t size() const noexcept
    {
        return observations_.size();
    }

private:
    std::unordered_map<
        std::string,
        RelayHealthObservation
    > observations_{};
};

} // namespace aegis::control
