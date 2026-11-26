#pragma once

#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>

namespace aegis::control {

// In-memory authorization for V2 reporting epochs.
//
// SECURITY REQUIREMENTS:
// - Only a trusted management component may call
//   authorize() or revoke().
// - Receiving a signed report must never create or
//   authorize its reporting epoch.
// - A previously used epoch must not be reauthorized.
// - Epoch state must eventually be durable.
// - This class does not verify signatures, timestamps,
//   relay permissions, or replay sequences.
// - Callers must provide synchronization if accessed
//   concurrently.
//
// Production use requires trusted epoch issuance,
// durable authorization history, and rollback protection.

class HealthReportEpochAuthorizationRegistry
{
public:
    [[nodiscard]]
    bool authorize(
        std::string_view reporter_id,
        std::string_view reporting_epoch)
    {
        if (reporter_id.empty() ||
            reporting_epoch.empty()) {
            return false;
        }

        const std::string reporter(reporter_id);
        const std::string epoch(reporting_epoch);

        // Never reuse an epoch that was previously issued
        // to this reporter, including revoked epochs.
        auto& used = used_epochs_[reporter];

        if (used.contains(epoch)) {
            return false;
        }

        used.insert(epoch);

        active_epochs_.insert_or_assign(
            reporter,
            epoch
        );

        return true;
    }

    [[nodiscard]]
    bool revoke(std::string_view reporter_id)
    {
        if (reporter_id.empty()) {
            return false;
        }

        return active_epochs_.erase(
            std::string(reporter_id)
        ) != 0;
    }

    [[nodiscard]]
    bool is_authorized(
        std::string_view reporter_id,
        std::string_view reporting_epoch) const
    {
        if (reporter_id.empty() ||
            reporting_epoch.empty()) {
            return false;
        }

        const auto existing =
            active_epochs_.find(
                std::string(reporter_id)
            );

        if (existing == active_epochs_.end()) {
            return false;
        }

        return existing->second == reporting_epoch;
    }

private:
    std::unordered_map<
        std::string,
        std::string
    > active_epochs_{};

    std::unordered_map<
        std::string,
        std::unordered_set<std::string>
    > used_epochs_{};
};

} // namespace aegis::control
