#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>

namespace aegis::control {

// Tracks the highest accepted sequence number for
// each authenticated reporter within one trusted epoch.
//
// SECURITY:
// Call accept() only after successful signature
// verification and reporter-to-relay authorization.
//
// This component is in-memory only. Production use
// requires authenticated epoch management and durable
// replay state across service restarts.
//
// Do not clear replay state merely because a reporter
// disconnects or reconnects.

class HealthReportReplayTracker
{
public:
    [[nodiscard]]
    bool accept(
        std::string_view reporter_id,
        std::uint64_t sequence_number)
    {
        if (reporter_id.empty() ||
            sequence_number == 0) {
            return false;
        }

        const std::string identity(reporter_id);

        const auto existing = highest_.find(identity);

        if (existing != highest_.end()) {
            if (sequence_number <= existing->second) {
                return false;
            }

            existing->second = sequence_number;
            return true;
        }

        highest_.emplace(
            identity,
            sequence_number
        );

        return true;
    }

    [[nodiscard]]
    std::uint64_t highest_accepted(
        std::string_view reporter_id) const
    {
        const auto existing =
            highest_.find(std::string(reporter_id));

        if (existing == highest_.end()) {
            return 0;
        }

        return existing->second;
    }

private:
    std::unordered_map<
        std::string,
        std::uint64_t
    > highest_{};
};

} // namespace aegis::control
