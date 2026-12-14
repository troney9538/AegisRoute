#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>

namespace aegis::control {

// Prototype epoch-aware V2 health-report replay tracker.
//
// Tracks sequence numbers independently for each
// (reporter_id, reporting_epoch) pair.
//
// SECURITY:
// - Call accept() only after signature verification,
//   reporter authorization, epoch authorization,
//   and timestamp freshness validation.
// - This class does not authorize reporting epochs.
// - State is in-memory only and is lost on restart.
// - Production requires durable, atomic replay updates.
// - Production must prevent epoch-history rollback.
// - Processing must be synchronized across threads.
// - Do not use this class for production intake.

class HealthReportEpochReplayTrackerV2
{
public:
    [[nodiscard]]
    bool accept(
        std::string_view reporter_id,
        std::string_view reporting_epoch,
        std::uint64_t sequence_number)
    {
        if (reporter_id.empty() ||
            reporting_epoch.empty() ||
            sequence_number == 0) {
            return false;
        }

        auto& epochs = highest_[std::string(reporter_id)];

        const std::string epoch(reporting_epoch);

        const auto existing = epochs.find(epoch);

        if (existing != epochs.end()) {
            if (sequence_number <= existing->second) {
                return false;
            }

            existing->second = sequence_number;
            return true;
        }

        epochs.emplace(epoch, sequence_number);
        return true;
    }

    [[nodiscard]]
    std::uint64_t highest_accepted(
        std::string_view reporter_id,
        std::string_view reporting_epoch) const
    {
        const auto reporter =
            highest_.find(std::string(reporter_id));

        if (reporter == highest_.end()) {
            return 0;
        }

        const auto epoch =
            reporter->second.find(std::string(reporting_epoch));

        if (epoch == reporter->second.end()) {
            return 0;
        }

        return epoch->second;
    }

private:
    std::unordered_map<
        std::string,
        std::unordered_map<std::string, std::uint64_t>
    > highest_{};
};

} // namespace aegis::control
