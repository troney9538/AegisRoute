#pragma once

#include <aegis/control/health_report_message.hpp>

#include <cstdint>
#include <string_view>
#include <vector>

namespace aegis::control {

// V2 is cryptographically domain-separated from V1.
// Existing V1 messages and verification remain unchanged.

inline constexpr std::string_view
    health_report_domain_v2{
        "AegisRoute/HealthReport/v2"
    };

struct SignedHealthReportFieldsV2
{
    std::string_view reporter_id{};

    // Nonempty authenticated epoch identifier.
    // Epoch issuance and authorization are separate.
    std::string_view reporting_epoch{};

    std::uint64_t sequence_number{0};

    // UTC Unix milliseconds claimed by the reporter.
    // This value is authenticated, but not automatically
    // trusted or proven accurate.
    std::uint64_t generated_at_unix_ms{0};

    HealthReport report{};
};

// Canonical, big-endian, length-prefixed encoding.
//
// SECURITY:
// - V2 signatures authenticate all fields below.
// - Epoch identifiers must be independently authorized.
// - Timestamp validity requires trusted receiver time.
// - Replay state must survive process restarts.
// - This function does not authorize or accept reports.
//
// On failure, output remains unchanged.

[[nodiscard]]
inline bool encode_health_report_message_v2(
    const SignedHealthReportFieldsV2& fields,
    std::vector<std::uint8_t>& output)
{
    if (fields.reporter_id.empty() ||
        fields.reporting_epoch.empty() ||
        fields.report.relay_id.empty() ||
        fields.sequence_number == 0 ||
        fields.generated_at_unix_ms == 0 ||
        fields.report.round_trip_time.count() < 0) {
        return false;
    }

    const auto status =
        static_cast<std::uint8_t>(
            fields.report.status
        );

    if (status >
        static_cast<std::uint8_t>(
            RelayHealthStatus::unavailable
        )) {
        return false;
    }

    std::vector<std::uint8_t> candidate{};

    if (!detail::append_string(
            candidate,
            health_report_domain_v2
        ) ||
        !detail::append_string(
            candidate,
            fields.reporter_id
        ) ||
        !detail::append_string(
            candidate,
            fields.reporting_epoch
        ) ||
        !detail::append_string(
            candidate,
            fields.report.relay_id
        )) {
        return false;
    }

    detail::append_u64(
        candidate,
        fields.sequence_number
    );

    detail::append_u64(
        candidate,
        fields.generated_at_unix_ms
    );

    candidate.push_back(status);

    detail::append_u64(
        candidate,
        static_cast<std::uint64_t>(
            fields.report.round_trip_time.count()
        )
    );

    detail::append_u32(
        candidate,
        fields.report.consecutive_failures
    );

    output = std::move(candidate);

    return true;
}

} // namespace aegis::control
