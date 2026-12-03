#pragma once

#include <aegis/control/health_report_message_v2.hpp>
#include <aegis/crypto/hybrid_signature.hpp>

#include <utility>

namespace aegis::control {

struct SignedHealthReportFieldsV3 {
    SignedHealthReportFieldsV2 health{};
    std::string_view relay_instance_id{};
};

[[nodiscard]] inline bool encode_health_report_message_v3(
    const SignedHealthReportFieldsV3& fields,
    std::vector<std::uint8_t>& output)
{
    if (fields.relay_instance_id.empty())
        return false;

    std::vector<std::uint8_t> health{};
    if (!encode_health_report_message_v2(fields.health, health))
        return false;

    std::vector<std::uint8_t> candidate{};
    if (!detail::append_string(candidate, "AegisRoute/HealthReport/v3") ||
        !detail::append_string(candidate, fields.relay_instance_id)) {
        return false;
    }

    candidate.insert(candidate.end(), health.begin(), health.end());
    output = std::move(candidate);
    return true;
}

[[nodiscard]] inline bool verify_signed_health_report_v3(
    const SignedHealthReportFieldsV3& fields,
    const crypto::HybridSignature& signature,
    const crypto::HybridPublicKeys& trusted_keys,
    std::string_view expected_reporter_id)
{
    if (expected_reporter_id.empty() ||
        fields.health.reporter_id != expected_reporter_id) {
        return false;
    }

    std::vector<std::uint8_t> message{};
    return encode_health_report_message_v3(fields, message) &&
        crypto::hybrid_verify(trusted_keys, message, signature);
}

} // namespace aegis::control
