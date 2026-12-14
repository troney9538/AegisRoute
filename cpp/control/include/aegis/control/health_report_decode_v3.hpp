#pragma once

#include <aegis/control/health_report_message_v3.hpp>

#include <limits>
#include <span>

namespace aegis::control {

inline constexpr std::size_t max_health_report_bytes_v3 = 4096;

// The string views in output borrow from the input frame.
[[nodiscard]] inline bool decode_health_report_message_v3(
    std::span<const std::uint8_t> input,
    SignedHealthReportFieldsV3& output)
{
    if (input.empty() || input.size() > max_health_report_bytes_v3)
        return false;

    const auto read_number = [&input](std::size_t width, std::uint64_t& value) {
        if (input.size() < width)
            return false;

        value = 0;
        for (const auto byte : input.first(width))
            value = (value << 8U) | byte;

        input = input.subspan(width);
        return true;
    };

    const auto read_string = [&](std::string_view& value) {
        constexpr std::uint64_t max_field_bytes = 128;
        std::uint64_t length{};
        if (!read_number(4, length) || length == 0 ||
            length > max_field_bytes || length > input.size())
            return false;

        const auto size = static_cast<std::size_t>(length);
        value = {reinterpret_cast<const char*>(input.data()), size};
        input = input.subspan(size);
        return true;
    };

    SignedHealthReportFieldsV3 candidate{};
    auto& health = candidate.health;
    std::string_view domain{}, relay_id{};
    std::uint64_t status{}, rtt{}, failures{};
    using Milliseconds = std::chrono::milliseconds;

    if (!read_string(domain) || domain != "AegisRoute/HealthReport/v3" ||
        !read_string(candidate.relay_instance_id) ||
        !read_string(domain) || domain != health_report_domain_v2 ||
        !read_string(health.reporter_id) ||
        !read_string(health.reporting_epoch) ||
        !read_string(relay_id) ||
        !read_number(8, health.sequence_number) || health.sequence_number == 0 ||
        !read_number(8, health.generated_at_unix_ms) || health.generated_at_unix_ms == 0 ||
        !read_number(1, status) ||
        status > static_cast<std::uint8_t>(RelayHealthStatus::unavailable) ||
        !read_number(8, rtt) ||
        rtt > static_cast<std::uint64_t>(
            std::numeric_limits<Milliseconds::rep>::max()) ||
        !read_number(4, failures) || !input.empty())
        return false;

    health.report.relay_id = relay_id;
    health.report.status = static_cast<RelayHealthStatus>(status);
    health.report.round_trip_time = Milliseconds{static_cast<Milliseconds::rep>(rtt)};
    health.report.consecutive_failures = static_cast<std::uint32_t>(failures);
    output = std::move(candidate);
    return true;
}

} // namespace aegis::control
