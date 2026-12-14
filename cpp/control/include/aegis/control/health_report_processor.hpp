#pragma once

#include <aegis/control/health_report_authorization.hpp>
#include <aegis/control/health_report_replay.hpp>
#include <aegis/control/health_report_verifier.hpp>

#include <aegis/crypto/hybrid_signature.hpp>

#include <string_view>

namespace aegis::control {

// Coordinates cryptographic verification, authorization,
// and replay protection for a signed health report.
//
// SECURITY REQUIREMENTS:
// - trusted_public_keys must come from a trusted identity
//   registry and be bound to expected_reporter_id.
// - Authorization policy must come from a trusted source.
// - Processing must be serialized per reporter, or guarded
//   by appropriate synchronization.
// - Replay state must eventually be durable and bound to
//   authenticated reporting epochs.
// - Freshness and independent health evidence remain
//   separate requirements.
//
// This processor does not update relay health or routing.

class HealthReportProcessor
{
public:
    HealthReportProcessor(
        const HealthReportAuthorizationRegistry& authorization,
        HealthReportReplayTracker& replay)
        : authorization_(authorization),
          replay_(replay)
    {
    }

    [[nodiscard]]
    bool process(
        const SignedHealthReportFields& fields,
        const crypto::HybridSignature& signature,
        const crypto::HybridPublicKeys& trusted_public_keys,
        std::string_view expected_reporter_id)
    {
        // Never modify replay state before verifying
        // the complete hybrid signature.
        if (!verify_signed_health_report(
                fields,
                signature,
                trusted_public_keys,
                expected_reporter_id)) {
            return false;
        }

        // A valid signature does not automatically grant
        // permission to report on every relay.
        if (!authorization_.is_authorized(
                expected_reporter_id,
                fields.report.relay_id)) {
            return false;
        }

        // Advance replay state only after successful
        // cryptographic verification and authorization.
        return replay_.accept(
            expected_reporter_id,
            fields.sequence_number
        );
    }

private:
    const HealthReportAuthorizationRegistry&
        authorization_;

    HealthReportReplayTracker& replay_;
};

} // namespace aegis::control
