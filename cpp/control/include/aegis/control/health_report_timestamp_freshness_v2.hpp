#pragma once

#include <cstdint>

namespace aegis::control {

// Validates the generation timestamp authenticated by
// a V2 health-report hybrid signature.
//
// All timestamps and durations use milliseconds.
//
// SECURITY:
// - Call only after successful V2 signature verification.
// - now_unix_ms must come from a trusted receiver clock.
// - Clock synchronization and rollback detection remain
//   responsibilities of the receiving service.
// - This policy cannot prove the reporter's clock was
//   accurate when the report was generated.
// - Epoch authorization and durable replay protection
//   are separate requirements.

class HealthReportTimestampFreshnessV2
{
public:
    HealthReportTimestampFreshnessV2(
        std::uint64_t maximum_age_ms,
        std::uint64_t maximum_future_skew_ms)
        : maximum_age_ms_(maximum_age_ms),
          maximum_future_skew_ms_(maximum_future_skew_ms)
    {
    }

    [[nodiscard]]
    bool is_fresh(
        std::uint64_t generated_at_unix_ms,
        std::uint64_t now_unix_ms) const
    {
        if (maximum_age_ms_ == 0 ||
            now_unix_ms == 0 ||
            generated_at_unix_ms == 0) {
            return false;
        }

        if (generated_at_unix_ms <= now_unix_ms) {
            return (now_unix_ms -
                    generated_at_unix_ms) <=
                   maximum_age_ms_;
        }

        return (generated_at_unix_ms -
                now_unix_ms) <=
               maximum_future_skew_ms_;
    }

    [[nodiscard]]
    std::uint64_t maximum_age_ms() const
    {
        return maximum_age_ms_;
    }

    [[nodiscard]]
    std::uint64_t maximum_future_skew_ms() const
    {
        return maximum_future_skew_ms_;
    }

private:
    std::uint64_t maximum_age_ms_{0};
    std::uint64_t maximum_future_skew_ms_{0};
};

} // namespace aegis::control
