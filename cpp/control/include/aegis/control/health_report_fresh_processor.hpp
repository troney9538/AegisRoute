#pragma once

#include <aegis/control/health_report_freshness.hpp>
#include <aegis/control/health_report_processor.hpp>

#include <aegis/crypto/hybrid_signature.hpp>

#include <string_view>

namespace aegis::control {

// Controlled, freshness-aware health-report processing.
//
// The caller must supply timestamps established by a
// trusted receiving service using its local steady clock.
//
// SECURITY LIMITATIONS:
// - This checks local observation age, not the signed
//   report's original generation time.
// - Do not accept timestamps from untrusted reporters.
// - Trusted public keys must be bound to the reporter.
// - Reporting epochs and durable replay state are not
//   implemented.
// - Processing must be serialized or synchronized.
// - This component does not update relay health or routing.
//
// An expired observation is rejected BEFORE replay state
// can be advanced.

class HealthReportFreshProcessor
{
public:
    using TimePoint =
        HealthReportFreshnessPolicy::TimePoint;

    HealthReportFreshProcessor(
        HealthReportProcessor& processor,
        const HealthReportFreshnessPolicy& freshness)
        : processor_(processor),
          freshness_(freshness)
    {
    }

    [[nodiscard]]
    bool process(
        const SignedHealthReportFields& fields,
        const crypto::HybridSignature& signature,
        const crypto::HybridPublicKeys& trusted_public_keys,
        std::string_view expected_reporter_id,
        TimePoint received_at,
        TimePoint now)
    {
        // Reject expired or invalid observation timestamps
        // before invoking the replay-state-changing processor.
        if (!freshness_.is_fresh(received_at, now)) {
            return false;
        }

        return processor_.process(
            fields,
            signature,
            trusted_public_keys,
            expected_reporter_id
        );
    }

private:
    HealthReportProcessor& processor_;

    const HealthReportFreshnessPolicy&
        freshness_;
};

} // namespace aegis::control
