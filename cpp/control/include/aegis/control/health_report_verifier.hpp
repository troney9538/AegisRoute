#pragma once

#include <aegis/control/health_report_message.hpp>
#include <aegis/crypto/hybrid_signature.hpp>

#include <string_view>
#include <vector>

namespace aegis::control {

// Verifies a health report against caller-supplied trusted keys.
//
// Security requirements for the calling service:
// - Resolve keys from a trusted identity registry.
// - Authorize the reporter for the target relay.
// - Enforce sequence-number replay protection.
// - Enforce report freshness and session/epoch binding.
//
// Successful verification alone does not authorize
// an update to the RelayHealthRegistry.

[[nodiscard]]
inline bool verify_signed_health_report(
    const SignedHealthReportFields& fields,
    const crypto::HybridSignature& signature,
    const crypto::HybridPublicKeys& trusted_public_keys,
    std::string_view expected_reporter_id)
{
    if (expected_reporter_id.empty() ||
        fields.reporter_id != expected_reporter_id) {
        return false;
    }

    std::vector<std::uint8_t> message{};

    if (!encode_health_report_message(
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
