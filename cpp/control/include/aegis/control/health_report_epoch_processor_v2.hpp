#pragma once

#include <aegis/control/health_report_authorization.hpp>
#include <aegis/control/health_report_epoch_authorization.hpp>
#include <aegis/control/health_report_epoch_replay_v2.hpp>
#include <aegis/control/health_report_timestamp_freshness_v2.hpp>
#include <aegis/control/health_report_verifier_v2.hpp>

#include <cstdint>
#include <string_view>

namespace aegis::control {

// Prototype V2 health-report processor with
// reporter-and-epoch-scoped replay tracking.
//
// SECURITY:
// - Trusted public keys must be bound to reporter identity.
// - Reporter-to-relay permissions must come from trusted
//   administrative configuration.
// - Reporting epochs must be independently authorized.
// - Receiver time must come from a trusted clock.
// - Clock synchronization and rollback detection are external.
// - Replay state and epoch history are currently in-memory.
// - Production requires durable, atomic replay updates and
//   persistent, rollback-resistant epoch authorization.
// - Validation and replay acceptance must be synchronized
//   with epoch transitions and authorization changes.
// - This class must not be used for production intake.
// - No relay-health registry or routing updates occur here.

class HealthReportEpochProcessorV2
{
public:
    HealthReportEpochProcessorV2(
        const HealthReportAuthorizationRegistry& authorization,
        const HealthReportEpochAuthorizationRegistry& epochs,
        const HealthReportTimestampFreshnessV2& freshness,
        HealthReportEpochReplayTrackerV2& replay)
        : authorization_(authorization),
          epochs_(epochs),
          freshness_(freshness),
          replay_(replay)
    {
    }

    [[nodiscard]]
    bool process(
        const SignedHealthReportFieldsV2& fields,
        const crypto::HybridSignature& signature,
        const crypto::HybridPublicKeys& trusted_public_keys,
        std::string_view expected_reporter_id,
        std::uint64_t now_unix_ms)
    {
        // 1. Verify the complete signed V2 report.
        if (!verify_signed_health_report_v2(
                fields,
                signature,
                trusted_public_keys,
                expected_reporter_id
            )) {
            return false;
        }

        // 2. Check reporter-to-relay authorization.
        if (!authorization_.is_authorized(
                expected_reporter_id,
                fields.report.relay_id
            )) {
            return false;
        }

        // 3. Require the currently authorized epoch.
        if (!epochs_.is_authorized(
                expected_reporter_id,
                fields.reporting_epoch
            )) {
            return false;
        }

        // 4. Validate the authenticated generation time.
        if (!freshness_.is_fresh(
                fields.generated_at_unix_ms,
                now_unix_ms
            )) {
            return false;
        }

        // 5. Advance only this reporter/epoch sequence.
        //
        // WARNING: This is an in-memory prototype.
        // Production requires durable atomic updates.
        return replay_.accept(
            expected_reporter_id,
            fields.reporting_epoch,
            fields.sequence_number
        );
    }

private:
    const HealthReportAuthorizationRegistry& authorization_;
    const HealthReportEpochAuthorizationRegistry& epochs_;
    const HealthReportTimestampFreshnessV2& freshness_;
    HealthReportEpochReplayTrackerV2& replay_;
};

} // namespace aegis::control
