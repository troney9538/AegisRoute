#pragma once

#include <aegis/control/relay_health_intake.hpp>

#include <array>
#include <cstdint>
#include <limits>
#include <string_view>
#include <vector>

namespace aegis::control {

inline constexpr std::string_view
    health_report_domain{"AegisRoute/HealthReport/v1"};

struct SignedHealthReportFields
{
    std::string_view reporter_id{};
    std::uint64_t sequence_number{0};
    HealthReport report{};
};

namespace detail {

inline void append_u32(
    std::vector<std::uint8_t>& output,
    std::uint32_t value)
{
    for (int shift = 24; shift >= 0; shift -= 8) {
        output.push_back(
            static_cast<std::uint8_t>(value >> shift)
        );
    }
}

inline void append_u64(
    std::vector<std::uint8_t>& output,
    std::uint64_t value)
{
    for (int shift = 56; shift >= 0; shift -= 8) {
        output.push_back(
            static_cast<std::uint8_t>(value >> shift)
        );
    }
}

inline bool append_string(
    std::vector<std::uint8_t>& output,
    std::string_view value)
{
    if (value.empty() ||
        value.size() >
            std::numeric_limits<std::uint32_t>::max()) {
        return false;
    }

    append_u32(
        output,
        static_cast<std::uint32_t>(value.size())
    );

    for (unsigned char character : value) {
        output.push_back(character);
    }

    return true;
}

} // namespace detail

[[nodiscard]]
inline bool encode_health_report_message(
    const SignedHealthReportFields& fields,
    std::vector<std::uint8_t>& output)
{
    if (fields.report.relay_id.empty() ||
        fields.report.round_trip_time.count() < 0 ||
        fields.sequence_number == 0) {
        return false;
    }

    const auto status =
        static_cast<std::uint8_t>(fields.report.status);

    if (status >
        static_cast<std::uint8_t>(
            RelayHealthStatus::unavailable
        )) {
        return false;
    }

    std::vector<std::uint8_t> candidate{};

    if (!detail::append_string(
            candidate,
            health_report_domain
        ) ||
        !detail::append_string(
            candidate,
            fields.reporter_id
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
