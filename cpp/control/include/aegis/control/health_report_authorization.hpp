#pragma once

#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>

namespace aegis::control {

// In-memory reporter-to-relay authorization policy.
//
// This component does not authenticate reporters.
// The calling service must first verify the reporter's
// cryptographic identity using trusted public keys.
//
// Authorization entries must originate from a trusted
// administrative or Trust Service configuration.

class HealthReportAuthorizationRegistry
{
public:
    [[nodiscard]]
    bool authorize(
        std::string_view reporter_id,
        std::string_view relay_id)
    {
        if (reporter_id.empty() || relay_id.empty()) {
            return false;
        }

        return permissions_[
            std::string(reporter_id)
        ].insert(
            std::string(relay_id)
        ).second;
    }

    [[nodiscard]]
    bool revoke(
        std::string_view reporter_id,
        std::string_view relay_id)
    {
        const auto reporter =
            permissions_.find(std::string(reporter_id));

        if (reporter == permissions_.end()) {
            return false;
        }

        const bool removed =
            reporter->second.erase(
                std::string(relay_id)
            ) != 0;

        if (reporter->second.empty()) {
            permissions_.erase(reporter);
        }

        return removed;
    }

    [[nodiscard]]
    bool is_authorized(
        std::string_view reporter_id,
        std::string_view relay_id) const
    {
        if (reporter_id.empty() || relay_id.empty()) {
            return false;
        }

        const auto reporter =
            permissions_.find(std::string(reporter_id));

        if (reporter == permissions_.end()) {
            return false;
        }

        return reporter->second.contains(
            std::string(relay_id)
        );
    }

private:
    std::unordered_map<
        std::string,
        std::unordered_set<std::string>
    > permissions_{};
};

} // namespace aegis::control
