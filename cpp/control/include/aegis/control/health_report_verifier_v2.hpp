#pragma once

#include <aegis/control/health_report_message_v2.hpp>
#include <aegis/crypto/hybrid_signature.hpp>

#include <string_view>
#include <vector>

namespace aegis::control {

// Verifies both signatures over the complete V2
// health-report message.
//
// SECURITY REQUIREMENTS:
// - Public keys must be resolved from a trusted identity
//   registry and bound to expected_reporter_id.
// - Both Ed25519 and ML-DSA-65 must verify.
// - Reporting epochs must be independently authorized.
// - Generation timestamps require trusted-time checks.
// - Durable replay protection is required before
//   production acceptance.
// - Successful verification does not authorize routing
//   or relay-health updates.
//
// V1 messages are not accepted through this verifier.

[[nodiscard]]
inline bool verify_signed_health_report_v2(
    const SignedHealthReportFieldsV2& fields,
    const crypto::HybridSignature& signature,
    const crypto::HybridPublicKeys& trusted_public_keys,
    std::string_view expected_reporter_id)
{
    if (expected_reporter_id.empty() ||
        fields.reporter_id != expected_reporter_id) {
        return false;
    }

    std::vector<std::uint8_t> message{};

    if (!encode_health_report_message_v2(
            fields,
            message
        )) {
        return false;
    }

    return crypto::hybrid_verify(
        trusted_public_keys,
        message,
        signature
    );
}

} // namespace aegis::control
