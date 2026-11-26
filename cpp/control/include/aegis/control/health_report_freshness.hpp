#pragma once

#include <chrono>

namespace aegis::control {

// Validates the age of an observation using a trusted
// local monotonic clock.
//
// SECURITY LIMITATIONS:
// - This does not authenticate report generation time.
// - The signed report currently lacks a generation
//   timestamp and authenticated reporting epoch.
// - received_at must be assigned by the receiving
//   service, never supplied by an untrusted reporter.
// - A report must not be considered independently
//   verified healthy solely because it is fresh.
//
// This component does not update routing or relay state.

class HealthReportFreshnessPolicy
{
public:
    using Clock = std::chrono::steady_clock;
    using Duration = Clock::duration;
    using TimePoint = Clock::time_point;

    explicit HealthReportFreshnessPolicy(
        Duration maximum_age)
        : maximum_age_(maximum_age)
    {
    }

    [[nodiscard]]
    bool is_fresh(
        TimePoint received_at,
        TimePoint now) const
    {
        if (maximum_age_ <= Duration::zero()) {
            return false;
        }

        if (received_at > now) {
            return false;
        }

        return (now - received_at) <= maximum_age_;
    }

    [[nodiscard]]
    Duration maximum_age() const
    {
        return maximum_age_;
    }

private:
    Duration maximum_age_;
};

} // namespace aegis::control
