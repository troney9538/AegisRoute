#pragma once

#include <chrono>
#include <cstdint>
#include <string>
#include <string_view>

namespace aegis::control {

enum class RelayHealthStatus
{
    unknown,
    healthy,
    degraded,
    unavailable
};

struct RelayHealthObservation
{
    std::string relay_id{};
    RelayHealthStatus status{
        RelayHealthStatus::unknown
    };

    std::chrono::steady_clock::time_point observed_at{};
    std::chrono::milliseconds round_trip_time{0};

    std::uint32_t consecutive_failures{0};
    std::string instance_id{};
};

[[nodiscard]] inline bool is_observation_fresh(
    const RelayHealthObservation& observation,
    const std::chrono::steady_clock::time_point now,
    const std::chrono::milliseconds maximum_age)
{
    if (observation.relay_id.empty() ||
        maximum_age.count() <= 0 ||
        observation.observed_at >
            now) {
        return false;
    }

    return now - observation.observed_at <= maximum_age;
}

[[nodiscard]] inline bool is_relay_usable(
    const RelayHealthObservation& observation,
    const std::chrono::steady_clock::time_point now,
    const std::chrono::milliseconds maximum_age)
{
    if (!is_observation_fresh(
            observation,
            now,
            maximum_age)) {
        return false;
    }

    return observation.status ==
               RelayHealthStatus::healthy ||
           observation.status ==
               RelayHealthStatus::degraded;
}

} // namespace aegis::control
