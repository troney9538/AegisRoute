#include <aegis/control/adaptive_route_allocator.hpp>

#include <algorithm>
#include <cassert>
#include <chrono>
#include <iostream>
#include <map>
#include <set>
#include <string>
#include <vector>

using namespace aegis::control;
using namespace std::chrono_literals;

namespace {

using Clock = std::chrono::steady_clock;

unsigned checks = 0;

void check(bool condition, const std::string& message)
{
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        std::exit(1);
    }

    ++checks;
    std::cout << "PASS: " << message << '\n';
}

RelayInventorySnapshot make_inventory()
{
    RelayInventorySnapshot inventory;
    inventory.generation = 1;

    for (char domain = 'A'; domain <= 'F'; ++domain) {
        const int count = domain <= 'D' ? 3 : 1;

        for (int n = 1; n <= count; ++n) {
            RelayRecord relay;

            relay.relay_id =
                std::string(1, domain) +
                std::to_string(n);

            relay.domain =
                static_cast<RelayDomain>(domain);

            relay.ipv4_address =
                "10.250." +
                std::to_string(domain - 'A' + 1) +
                "." + std::to_string(n);

            relay.instance_id =
                relay.relay_id + "-instance-1";

            relay.state =
                RelayAdministrativeState::enabled;

            inventory.relays.push_back(relay);
        }
    }

    return inventory;
}

bool observe(
    RouteEvaluationService& evaluation,
    const RelayRecord& relay,
    Clock::time_point timestamp,
    RelayHealthStatus status =
        RelayHealthStatus::healthy)
{
    RelayHealthObservation observation{};

    observation.relay_id = relay.relay_id;
    observation.instance_id = relay.instance_id;
    observation.status = status;
    observation.observed_at = timestamp;

    return evaluation.update_health(
        std::move(observation)
    );
}

bool contains(
    const RouteCandidate& route,
    const std::string& relay)
{
    return std::find(
        route.relay_ids.begin(),
        route.relay_ids.end(),
        relay
    ) != route.relay_ids.end();
}

void print_route(
    const std::string& label,
    const RouteCandidate& route)
{
    std::cout << label << ": ";

    for (const auto& relay : route.relay_ids) {
        std::cout << relay << ' ';
    }

    std::cout << '\n';
}

bool primary_distinct(
    const RouteCandidate& route,
    const RouteEvaluationService& evaluation)
{
    std::set<RelayDomain> domains;

    for (const auto& id : route.relay_ids) {
        const auto* relay =
            evaluation.directory().find(id);

        if (relay == nullptr ||
            relay->domain == RelayDomain::E ||
            relay->domain == RelayDomain::F ||
            !domains.insert(relay->domain).second) {
            return false;
        }
    }

    return true;
}

} // namespace

int main()
{
    const AdaptiveRouteAllocator allocator;
    RouteEvaluationService evaluation;

    const auto now = Clock::now();
    const auto age = 30s;

    auto inventory = make_inventory();

    check(
        !allocator.select(evaluation, now, age, 3, {}),
        "Empty inventory fails closed"
    );

    check(
        !allocator.select(evaluation, now, age, 4, {}),
        "Empty inventory denies four-hop allocation"
    );

    check(
        evaluation.apply_inventory(inventory, false) ==
            InventoryApplyResult::unauthorized_source,
        "Unauthenticated inventory rejected"
    );

    check(
        evaluation.inventory_generation() == 0,
        "Rejected inventory does not advance generation"
    );

    check(
        evaluation.apply_inventory(inventory, true) ==
            InventoryApplyResult::applied,
        "Trusted fixture inventory accepted"
    );

    check(
        !allocator.select(evaluation, now, age, 3, {}),
        "Inventory without health fails closed"
    );

    for (const auto& relay : inventory.relays) {
        check(
            observe(evaluation, relay, now),
            "Health fixture accepted: " + relay.relay_id
        );
    }

    check(
        !allocator.select(evaluation, now, age, 2, {}),
        "Two-hop request rejected"
    );

    check(
        !allocator.select(evaluation, now, age, 5, {}),
        "Five-hop request rejected"
    );

    check(
        !allocator.select(evaluation, now, 0ms, 3, {}),
        "Zero freshness window rejected"
    );

    const auto forward =
        allocator.select(evaluation, now, age, 3, {});

    check(
        forward.has_value(),
        "Three-hop route dynamically allocated"
    );

    check(
        forward->inventory_generation == 1,
        "Allocation binds inventory generation"
    );

    check(
        primary_distinct(forward->route, evaluation),
        "Forward route uses distinct primary domains"
    );

    check(
        evaluation.evaluate(
            forward->route, now, age
        ).approved(),
        "Forward route passes existing Policy"
    );

    print_route("Forward allocation", forward->route);

    const auto reverse =
        allocator.select(
            evaluation, now, age, 3,
            {forward->route}
        );

    check(
        reverse.has_value(),
        "Second independent allocation succeeds"
    );

    check(
        reverse->route.relay_ids !=
            forward->route.relay_ids,
        "Identical route avoided"
    );

    bool disjoint = true;

    for (const auto& id : reverse->route.relay_ids) {
        if (contains(forward->route, id)) {
            disjoint = false;
        }
    }

    check(
        disjoint,
        "Unnecessary relay overlap avoided"
    );

    print_route(
        "Independent allocation",
        reverse->route
    );

    const auto four =
        allocator.select(evaluation, now, age, 4, {});

    check(
        four.has_value() &&
            four->route.relay_ids.size() == 4,
        "Four-hop allocation succeeds"
    );

    check(
        primary_distinct(four->route, evaluation),
        "Four-hop allocation uses four primary domains"
    );

    print_route("Four-hop allocation", four->route);

    std::map<std::string, std::set<std::size_t>>
        positions;

    std::set<std::vector<std::string>>
        unique_routes;

    bool all_valid = true;

    for (unsigned n = 0; n < 256; ++n) {
        const auto selected =
            allocator.select(
                evaluation, now, age, 3, {}
            );

        if (!selected ||
            !primary_distinct(
                selected->route, evaluation
            ) ||
            !evaluation.evaluate(
                selected->route, now, age
            ).approved()) {

            all_valid = false;
            break;
        }

        unique_routes.insert(
            selected->route.relay_ids
        );

        for (std::size_t i = 0;
             i < selected->route.relay_ids.size();
             ++i) {

            positions[
                selected->route.relay_ids[i]
            ].insert(i);
        }
    }

    check(
        all_valid,
        "256 randomized allocations satisfy Policy"
    );

    check(
        unique_routes.size() > 1,
        "Allocator produces different relay sequences"
    );

    bool dynamic_positions = false;

    for (const auto& [relay, observed] : positions) {
        std::cout << relay << " positions:";

        for (const auto position : observed) {
            std::cout << ' ' << position + 1;
        }

        std::cout << '\n';

        if (observed.size() == 3) {
            dynamic_positions = true;
        }
    }

    check(
        dynamic_positions,
        "Same relay selected in all three positions"
    );

    std::cout
        << "Unique routes observed: "
        << unique_routes.size()
        << "/256\n";

    check(
        !allocator.select(
            evaluation, now + 31s, age, 3, {}
        ),
        "Stale health prevents allocation"
    );

    check(
        !allocator.select(
            evaluation, now - 1s, age, 3, {}
        ),
        "Future-dated health prevents allocation"
    );

    const auto quarantined =
        forward->route.relay_ids.front();

    inventory.generation = 2;

    for (auto& relay : inventory.relays) {
        if (relay.relay_id == quarantined) {
            relay.state =
                RelayAdministrativeState::quarantined;
        }
    }

    check(
        evaluation.apply_inventory(inventory, true) ==
            InventoryApplyResult::applied,
        "Quarantine inventory update accepted"
    );

    const auto replacement =
        allocator.select(
            evaluation, now, age, 3, {}
        );

    check(
        replacement.has_value() &&
            !contains(
                replacement->route, quarantined
            ),
        "New allocation excludes quarantined relay"
    );

    check(
        !evaluation.evaluate(
            forward->route, now, age
        ).approved(),
        "Previously selected affected route now denied"
    );

    print_route(
        "Post-quarantine allocation",
        replacement->route
    );

    inventory.generation = 3;

    for (auto& relay : inventory.relays) {
        if (relay.relay_id == quarantined) {
            relay.state =
                RelayAdministrativeState::enabled;

            relay.instance_id =
                relay.relay_id + "-instance-2";
        }
    }

    check(
        evaluation.apply_inventory(inventory, true) ==
            InventoryApplyResult::applied,
        "Replacement instance inventory accepted"
    );

    check(
        !evaluation.directory().eligible(
            quarantined,
            evaluation.health(),
            now,
            age
        ),
        "Replacement cannot inherit old instance health"
    );

    for (const auto& relay : inventory.relays) {
        if (relay.relay_id == quarantined) {
            check(
                observe(
                    evaluation, relay, now + 1s
                ),
                "Replacement receives fresh health"
            );
        }
    }

    check(
        evaluation.directory().eligible(
            quarantined,
            evaluation.health(),
            now + 1s,
            age
        ),
        "Fresh instance health restores eligibility"
    );

    const auto reserve_not_needed = allocator.select(
        evaluation, now + 1s, age, 4, {}, RouteOperatingMode::emergency);
    check(reserve_not_needed && primary_distinct(reserve_not_needed->route, evaluation),
          "Emergency selection preserves available primary domains");

    inventory.generation = 4;

    for (auto& relay : inventory.relays) {
        if (relay.domain == RelayDomain::C ||
            relay.domain == RelayDomain::D) {

            relay.state =
                RelayAdministrativeState::disabled;
        }
    }

    check(
        evaluation.apply_inventory(inventory, true) ==
            InventoryApplyResult::applied,
        "Domain availability update accepted"
    );

    check(
        !allocator.select(
            evaluation, now + 1s, age, 3, {}
        ),
        "Insufficient primary domains fails closed"
    );

    check(
        !allocator.select(
            evaluation, now + 1s, age, 4, {}
        ),
        "No automatic E/F standby activation"
    );

    check(
        evaluation.apply_inventory(inventory, true) ==
            InventoryApplyResult::stale_generation,
        "Repeated inventory generation rejected"
    );

    const auto emergency = RouteOperatingMode::emergency;
    const auto three_reserve = allocator.select(evaluation, now + 1s, age, 3, {}, emergency);
    check(three_reserve && (contains(three_reserve->route, "E1") != contains(three_reserve->route, "F1")),
          "Three-hop recovery uses minimum one reserve domain");
    const auto four_reserve = allocator.select(evaluation, now + 1s, age, 4, {}, emergency);
    check(four_reserve && contains(four_reserve->route, "E1") && contains(four_reserve->route, "F1"),
          "Four-hop recovery uses both reserve domains when required");
    check(evaluation.evaluate(four_reserve->route, now + 1s, age, emergency).approved(),
          "Reserve route passes emergency policy");
    check(!evaluation.evaluate(four_reserve->route, now + 1s, age).approved(),
          "Reserve route remains denied by normal policy");
    check(!evaluation.evaluate(four_reserve->route, now + 1s, age,
                               static_cast<RouteOperatingMode>(99)).approved(),
          "Policy denies a reserve route with an unknown operating mode");
    check(!allocator.select(evaluation, now + 31s, age, 4, {}, emergency),
          "Stale reserve health fails closed");
    check(!allocator.select(evaluation, now + 1s, age, 4, {}, static_cast<RouteOperatingMode>(99)),
          "Unknown operating mode fails closed");
    const auto without_e = allocator.select(
        evaluation, now + 1s, age, 3, {}, emergency, {"E1"});
    check(without_e && contains(without_e->route, "F1") &&
              !contains(without_e->route, "E1"),
          "Controller exclusion leaves an eligible reserve candidate");
    check(!allocator.select(evaluation, now + 1s, age, 4, {}, emergency, {"E1"}),
          "Excluded reserve cannot satisfy four-hop recovery");

    inventory.generation = 5;
    for (auto& relay : inventory.relays) {
        if (relay.domain == RelayDomain::E) relay.state = RelayAdministrativeState::quarantined;
    }
    check(evaluation.apply_inventory(inventory, true) == InventoryApplyResult::applied,
          "Reserve quarantine inventory accepted");
    check(!allocator.select(evaluation, now + 1s, age, 4, {}, emergency),
          "Quarantined reserve cannot satisfy four-hop recovery");
    const auto remaining = allocator.select(evaluation, now + 1s, age, 3, {}, emergency);
    check(remaining && contains(remaining->route, "F1") && !contains(remaining->route, "E1"),
          "Remaining eligible reserve supports three-hop recovery");

    std::cout
        << "\nChecks passed: " << checks
        << "\nFailures: 0"
        << "\nDYNAMIC ALLOCATION REGRESSION: PASS\n";

    return 0;
}
