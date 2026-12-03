#pragma once

#include <aegis/control/health_report_coordinator_v2.hpp>
#include <aegis/control/health_report_message_v3.hpp>
#include <aegis/control/route_evaluation_service.hpp>

namespace aegis::control {

// Serialize calls with inventory updates and route evaluation.
class HealthReportCoordinatorV3 final {
public:
    HealthReportCoordinatorV3(
        const TrustedReporterKeysV2& keys,
        const HealthReportTimestampFreshnessV2& freshness,
        persistence::SqliteReplayStateStoreV2& replay,
        RouteEvaluationService& routes) noexcept
        : keys_(keys), freshness_(freshness), replay_(replay), routes_(routes) {}

    [[nodiscard]] HealthReportCoordinatorResultV2 process(
        const SignedHealthReportFieldsV3& fields,
        const crypto::HybridSignature& signature,
        std::string_view expected_reporter_id,
        std::uint64_t now_unix_ms,
        std::chrono::steady_clock::time_point received_at)
    {
        using Result = HealthReportCoordinatorResultV2;
        const auto& health = fields.health;
        const auto& report = health.report;

        if (expected_reporter_id.empty() ||
            health.reporter_id != expected_reporter_id || now_unix_ms == 0 ||
            !freshness_.is_fresh(health.generated_at_unix_ms, now_unix_ms))
            return Result::rejected;

        const auto* relay = routes_.directory().find(report.relay_id);
        if (relay == nullptr || relay->instance_id.empty() ||
            relay->instance_id != fields.relay_instance_id)
            return Result::rejected;

        crypto::HybridPublicKeys trusted{};
        if (!keys_.resolve(expected_reporter_id, report.relay_id, now_unix_ms, trusted) ||
            !verify_signed_health_report_v3(fields, signature, trusted,
                                            expected_reporter_id))
            return Result::rejected;

        const auto replay = replay_.accept(
            expected_reporter_id, report.relay_id,
            health.reporting_epoch, health.sequence_number);
        if (replay == persistence::ReplayAcceptanceResult::storage_error)
            return Result::storage_error;
        if (replay != persistence::ReplayAcceptanceResult::accepted)
            return Result::rejected;

        RelayHealthObservation observation{};
        observation.relay_id = report.relay_id;
        observation.instance_id = fields.relay_instance_id;
        observation.status = report.status;
        observation.observed_at = received_at;
        observation.round_trip_time = report.round_trip_time;
        observation.consecutive_failures = report.consecutive_failures;
        return routes_.update_health(std::move(observation))
            ? Result::applied
            : Result::accepted_but_not_applied;
    }

private:
    const TrustedReporterKeysV2& keys_;
    const HealthReportTimestampFreshnessV2& freshness_;
    persistence::SqliteReplayStateStoreV2& replay_;
    RouteEvaluationService& routes_;
};

} // namespace aegis::control
