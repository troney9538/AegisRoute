#pragma once

#include <aegis/control/route_evaluation_service.hpp>

#include <openssl/rand.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <limits>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace aegis::control {

struct AdaptiveRouteSelection {
    RouteCandidate route;
    std::uint64_t inventory_generation{};
};

class AdaptiveRouteAllocator {
public:
    [[nodiscard]]
    std::optional<AdaptiveRouteSelection> select(
        const RouteEvaluationService& evaluation,
        std::chrono::steady_clock::time_point now,
        std::chrono::milliseconds maximum_age,
        std::size_t hop_count,
        const std::vector<RouteCandidate>& active_routes,
        RouteOperatingMode mode = RouteOperatingMode::normal,
        const std::set<std::string>& excluded_relays = {}
    ) const
    {
        if ((mode != RouteOperatingMode::normal &&
             mode != RouteOperatingMode::emergency) ||
            hop_count < 3 || hop_count > 4 ||
            maximum_age.count() <= 0 ||
            evaluation.inventory_generation() == 0) {
            return std::nullopt;
        }

        const auto records =
            evaluation.directory().snapshot();

        // Bound candidate enumeration in this initial
        // private-LAN implementation.
        if (records.size() > 64) {
            return std::nullopt;
        }

        std::vector<RelayRecord> eligible;

        for (const auto& relay : records) {
            if (relay.instance_id.empty() ||
                excluded_relays.contains(relay.relay_id)) {
                continue;
            }

            if (mode == RouteOperatingMode::normal &&
                (relay.domain == RelayDomain::E ||
                 relay.domain == RelayDomain::F)) {
                continue;
            }

            if (!evaluation.directory().eligible(
                    relay.relay_id,
                    evaluation.health(),
                    now,
                    maximum_age)) {
                continue;
            }

            eligible.push_back(relay);
        }

        if (eligible.size() < hop_count) {
            return std::nullopt;
        }

        RouteCandidate candidate;
        std::set<RelayDomain> domains;

        std::vector<RouteCandidate> best;

        using Score = std::vector<std::uint64_t>;

        std::optional<Score> best_score;

        const auto visit = [&](auto&& self) -> void {
            if (candidate.relay_ids.size() == hop_count) {
                if (!evaluation.evaluate(
                        candidate,
                        now,
                        maximum_age,
                        mode
                    ).approved()) {
                    return;
                }

                std::uint64_t identical = 0;
                std::uint64_t overlap = 0;
                std::uint64_t degraded = 0;
                std::uint64_t reserve = 0;

                for (const auto& active : active_routes) {
                    if (active.relay_ids ==
                        candidate.relay_ids) {
                        ++identical;
                    }

                    for (const auto& id :
                         candidate.relay_ids) {
                        if (std::find(
                                active.relay_ids.begin(),
                                active.relay_ids.end(),
                                id
                            ) != active.relay_ids.end()) {
                            ++overlap;
                        }
                    }
                }

                for (const auto& id :
                     candidate.relay_ids) {
                    const auto* record = evaluation.directory().find(id);
                    if (record->domain == RelayDomain::E ||
                        record->domain == RelayDomain::F) {
                        ++reserve;
                    }
                    const auto* observation =
                        evaluation.health().find(id);

                    if (observation != nullptr &&
                        observation->status ==
                            RelayHealthStatus::degraded) {
                        ++degraded;
                    }
                }

                const Score score{
                    reserve,
                    degraded,
                    identical,
                    overlap
                };

                if (!best_score ||
                    score < *best_score) {
                    best_score = score;
                    best.clear();
                    best.push_back(candidate);
                } else if (score == *best_score) {
                    best.push_back(candidate);
                }

                return;
            }

            for (const auto& relay : eligible) {
                if (domains.contains(relay.domain)) {
                    continue;
                }

                domains.insert(relay.domain);

                candidate.relay_ids.push_back(
                    relay.relay_id
                );

                self(self);

                candidate.relay_ids.pop_back();
                domains.erase(relay.domain);
            }
        };

        visit(visit);

        if (best.empty()) {
            return std::nullopt;
        }

        const auto index = random_index(best.size());

        if (!index) {
            return std::nullopt;
        }

        return AdaptiveRouteSelection{
            best[*index],
            evaluation.inventory_generation()
        };
    }

private:
    [[nodiscard]]
    static std::optional<std::size_t> random_index(
        std::size_t count)
    {
        if (count == 0) {
            return std::nullopt;
        }

        const auto n =
            static_cast<std::uint64_t>(count);

        // Rejection sampling avoids modulo bias.
        const std::uint64_t threshold =
            (std::uint64_t{0} - n) % n;

        for (unsigned attempt = 0;
             attempt < 128;
             ++attempt) {

            std::uint64_t value = 0;

            if (RAND_bytes(
                    reinterpret_cast<unsigned char*>(
                        &value),
                    sizeof(value)
                ) != 1) {
                return std::nullopt;
            }

            if (value >= threshold) {
                return static_cast<std::size_t>(
                    value % n
                );
            }
        }

        return std::nullopt;
    }
};

} // namespace aegis::control
