#pragma once

#include <aegis/control/health_report_authorization.hpp>
#include <aegis/control/health_report_epoch_authorization.hpp>
#include <aegis/control/health_report_replay.hpp>
#include <aegis/control/health_report_timestamp_freshness_v2.hpp>
#include <aegis/control/health_report_verifier_v2.hpp>

#include <cstdint>
#include <string_view>

namespace aegis::control {

// Prototype V2 health-report acceptance processor.
//
// SECURITY:
// - Trusted public keys must be bound to reporter identity.
// - Reporter-to-relay permissions must originate from
//   trusted administrative configuration.
// - Reporting epochs must be independently authorized.
// - Receiver time must come from a trusted clock.
// - Replay tracking is currently in-memory only.
// - Replay tracking is per reporter, not per epoch.
// - Production requires durable, epoch-aware replay state.
// - Processing must be synchronized per reporter.
// - This class must not be used for production intake.
// - No RelayHealthRegistry or routing updates occur here.

class HealthReportProcessorV2
{
public:
    HealthReportProcessorV2(
        const HealthReportAuthorizationRegistry& authorization,
        const HealthReportEpochAuthorizationRegistry& epochs,
        const HealthReportTimestampFreshnessV2& freshness,
        HealthReportReplayTracker& replay)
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
        // 1. Authenticate the complete V2 message.
        if (!verify_signed_health_report_v2(
                fields,
                signature,
                trusted_public_keys,
                expected_reporter_id
            )) {
            return false;
        }

        // 2. Authorize reporter for target relay.
        if (!authorization_.is_authorized(
                expected_reporter_id,
                fields.report.relay_id
            )) {
            return false;
        }

        // 3. Require independently authorized epoch.
        if (!epochs_.is_authorized(
                expected_reporter_id,
                fields.reporting_epoch
            )) {
            return false;
        }

        // 4. Validate authenticated generation time.
        if (!freshness_.is_fresh(
                fields.generated_at_unix_ms,
                now_unix_ms
            )) {
            return false;
        }

        // 5. Advance replay state only after all
        // preceding validation has succeeded.
        //
        // WARNING:
        // This tracker is not durable or epoch-aware.
        // It is retained here solely for prototype
        // integration testing.
        return replay_.accept(
            expected_reporter_id,
            fields.sequence_number
        );
    }

private:
    const HealthReportAuthorizationRegistry& authorization_;
    const HealthReportEpochAuthorizationRegistry& epochs_;
    const HealthReportTimestampFreshnessV2& freshness_;
    HealthReportReplayTracker& replay_;
};

} // namespace aegis::control
