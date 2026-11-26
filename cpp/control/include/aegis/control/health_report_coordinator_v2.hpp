#pragma once

#include <aegis/control/health_report_timestamp_freshness_v2.hpp>
#include <aegis/control/health_report_verifier_v2.hpp>
#include <aegis/control/relay_health_intake.hpp>
#include <aegis/persistence/sqlite_replay_state_store_v2.hpp>

#include <chrono>
#include <cstdint>
#include <string_view>

namespace aegis::control {

enum class HealthReportCoordinatorResultV2 {
    applied,
    rejected,
    storage_error,
    accepted_but_not_applied
};

class TrustedReporterKeysV2 {
public:
    virtual ~TrustedReporterKeysV2() = default;

    [[nodiscard]] virtual bool resolve(
        std::string_view reporter_id,
        std::string_view relay_id,
        std::uint64_t now_unix_ms,
        crypto::HybridPublicKeys& output) const = 0;
};

class HealthReportCoordinatorV2 final {
public:
    HealthReportCoordinatorV2(
        const TrustedReporterKeysV2& keys,
        const HealthReportTimestampFreshnessV2& freshness,
        persistence::SqliteReplayStateStoreV2& replay,
        RelayHealthIntake& intake) noexcept
        : keys_(keys),
          freshness_(freshness),
          replay_(replay),
          intake_(intake) {}

    [[nodiscard]] HealthReportCoordinatorResultV2 process(
        const SignedHealthReportFieldsV2& fields,
        const crypto::HybridSignature& signature,
        std::string_view expected_reporter_id,
        std::uint64_t now_unix_ms,
        std::chrono::steady_clock::time_point received_at)
    {
        using R = HealthReportCoordinatorResultV2;

        if (expected_reporter_id.empty() ||
            fields.reporter_id != expected_reporter_id ||
            now_unix_ms == 0)
            return R::rejected;

        crypto::HybridPublicKeys trusted{};

        if (!keys_.resolve(
                expected_reporter_id,
                fields.report.relay_id,
                now_unix_ms,
                trusted))
            return R::rejected;

        if (!verify_signed_health_report_v2(
                fields, signature, trusted, expected_reporter_id))
            return R::rejected;

        if (!freshness_.is_fresh(
                fields.generated_at_unix_ms, now_unix_ms))
            return R::rejected;

        const auto result = replay_.accept(
            expected_reporter_id,
            fields.report.relay_id,
            fields.reporting_epoch,
            fields.sequence_number);

        if (result == persistence::ReplayAcceptanceResult::storage_error)
            return R::storage_error;

        if (result != persistence::ReplayAcceptanceResult::accepted)
            return R::rejected;

        const HealthReportAuthorization authorization{
            .identity_authenticated = true,
            .relay_authorized = true
        };

        if (!intake_.accept(
                fields.report, authorization, received_at))
            return R::accepted_but_not_applied;

        return R::applied;
    }

private:
    const TrustedReporterKeysV2& keys_;
    const HealthReportTimestampFreshnessV2& freshness_;
    persistence::SqliteReplayStateStoreV2& replay_;
    RelayHealthIntake& intake_;
};

}
