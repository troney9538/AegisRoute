#pragma once

#include <aegis/control/relay_health_registry.hpp>

#include <chrono>
#include <cstdint>
#include <string>
#include <utility>

namespace aegis::control {

struct HealthReport
{
    std::string relay_id{};

    RelayHealthStatus status{
        RelayHealthStatus::unknown
    };

    std::chrono::milliseconds round_trip_time{0};

    std::uint32_t consecutive_failures{0};
};

struct HealthReportAuthorization
{
    bool identity_authenticated{false};
    bool relay_authorized{false};
};

class RelayHealthIntake
{
public:
    explicit RelayHealthIntake(
        RelayHealthRegistry& registry)
        : registry_(registry)
    {
    }

    [[nodiscard]]
    bool accept(
        const HealthReport& report,
        const HealthReportAuthorization& authorization,
        const std::chrono::steady_clock::time_point received_at)
    {
        if (!authorization.identity_authenticated ||
            !authorization.relay_authorized ||
            report.relay_id.empty() ||
            report.round_trip_time.count() < 0) {
            return false;
        }

        RelayHealthObservation observation{};

        observation.relay_id = report.relay_id;
        observation.status = report.status;
        observation.observed_at = received_at;
        observation.round_trip_time =
            report.round_trip_time;
        observation.consecutive_failures =
            report.consecutive_failures;

        return registry_.update(
            std::move(observation)
        );
    }

private:
    RelayHealthRegistry& registry_;
};

} // namespace aegis::control
