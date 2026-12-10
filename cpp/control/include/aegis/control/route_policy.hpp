#pragma once

#include <aegis/control/relay_directory.hpp>

#include <vector>
#include <set>
#include <chrono>
#include <string>

namespace aegis::control {

enum class RouteOperatingMode {
    normal,
    emergency
};

struct RouteCandidate {
    std::vector<std::string> relay_ids{};
};

enum class RouteDecision {
    approved,
    unknown_relay,
    duplicate_relay,
    duplicate_domain,
    relay_not_eligible,
    invalid_hop_count
};

struct RouteEvaluation {
    RouteDecision decision{RouteDecision::unknown_relay};

    [[nodiscard]]
    bool approved() const noexcept
    {
        return decision == RouteDecision::approved;
    }
};

class RoutePolicy {
public:
    [[nodiscard]]
    RouteEvaluation evaluate(
        const RouteCandidate& candidate,
        const RelayDirectory& directory,
        const RelayHealthRegistry& health,
        std::chrono::steady_clock::time_point now,
        std::chrono::milliseconds maximum_age,
        RouteOperatingMode mode = RouteOperatingMode::normal) const
    {
        if (mode != RouteOperatingMode::normal &&
            mode != RouteOperatingMode::emergency) {
            return {RouteDecision::relay_not_eligible};
        }

        // Three hops minimum; four distinct primary domains.
        // Larger routes require a separately approved policy.
        if (candidate.relay_ids.size() < 3 ||
            candidate.relay_ids.size() > 4) {
            return {RouteDecision::invalid_hop_count};
        }

        std::vector<const RelayRecord*> relays(
            candidate.relay_ids.size(), nullptr);

        for (std::size_t i = 0; i < relays.size(); ++i) {
            relays[i] = directory.find(candidate.relay_ids[i]);

            if (relays[i] == nullptr)
                return {RouteDecision::unknown_relay};

            for (std::size_t j = 0; j < i; ++j) {
                if (candidate.relay_ids[i] ==
                    candidate.relay_ids[j]) {
                    return {RouteDecision::duplicate_relay};
                }

                if (relays[i]->domain == relays[j]->domain)
                    return {RouteDecision::duplicate_domain};
            }

            if (mode == RouteOperatingMode::normal &&
                (relays[i]->domain == RelayDomain::E ||
                 relays[i]->domain == RelayDomain::F)) {
                return {RouteDecision::relay_not_eligible};
            }

            if (!directory.eligible(
                    candidate.relay_ids[i],
                    health, now, maximum_age)) {
                return {RouteDecision::relay_not_eligible};
            }
        }

        return {RouteDecision::approved};
    }
};

} // namespace aegis::control
