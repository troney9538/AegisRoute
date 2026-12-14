#include <aegis/control/controller_circuit_lifecycle.hpp>

#include <chrono>
#include <cstdlib>
#include <iostream>
#include <string>
#include <unistd.h>

using namespace aegis::control;

namespace {
unsigned passed = 0;
unsigned failed = 0;

void check(bool condition, const std::string& description)
{
    if (condition) {
        ++passed;
        std::cout << "PASS: " << description << '\n';
    } else {
        ++failed;
        std::cerr << "FAIL: " << description << '\n';
    }
}
}

int main()
{
    using namespace std::chrono;

    ControllerCircuitLifecycle controller{};
    RouteEvaluationService evaluation{};

    const ControllerPolicyClient unavailable_policy{
        "/tmp/aegis-no-policy-" +
        std::to_string(::getpid()) + ".sock"
    };

    const auto forward = CircuitDirection::forward;
    const auto returning = CircuitDirection::return_path;

    check(!controller.allocate_native_initial(
        "missing", forward, 41001,
        evaluation, unavailable_policy, 3),
        "Unknown session rejected");

    check(controller.create("session-one", forward),
        "Forward lifecycle created");

    check(controller.create("session-one", returning),
        "Independent return lifecycle created");

    check(controller.create("session-two", forward),
        "Second session lifecycle created");

    check(!controller.create("session-one", forward),
        "Duplicate lifecycle rejected");

    check(!controller.allocate_native_initial(
        "session-one", forward, 0,
        evaluation, unavailable_policy, 3),
        "Zero wire circuit ID rejected");

    check(!controller.allocate_native_initial(
        "session-one", forward, 41001,
        evaluation, unavailable_policy, 3),
        "Allocation without inventory rejected");

    RelayInventorySnapshot inventory{};
    inventory.generation = 1;

    const RelayDomain domains[] = {
        RelayDomain::A,
        RelayDomain::B,
        RelayDomain::C,
        RelayDomain::D
    };

    for (unsigned d = 0; d < 4; ++d) {
        for (unsigned n = 1; n <= 3; ++n) {
            RelayRecord relay{};

            relay.relay_id =
                std::string(1, static_cast<char>('A' + d)) +
                std::to_string(n);

            relay.domain = domains[d];

            relay.ipv4_address =
                "10.250." + std::to_string(d + 1) +
                "." + std::to_string(n + 10);

            relay.ipv6_address =
                "fd00:" + std::to_string(d + 1) +
                "::" + std::to_string(n + 10);

            relay.instance_id =
                relay.relay_id + "-instance-1";

            relay.state =
                RelayAdministrativeState::enabled;

            inventory.relays.push_back(relay);
        }
    }

    check(evaluation.apply_inventory(inventory, true) ==
        InventoryApplyResult::applied,
        "Synthetic authenticated inventory accepted");

    const auto now = steady_clock::now();

    for (const auto& relay : inventory.relays) {
        RelayHealthObservation health{};
        health.relay_id = relay.relay_id;
        health.instance_id = relay.instance_id;
        health.status = RelayHealthStatus::healthy;
        health.observed_at = now;

        check(evaluation.update_health(health),
            "Fresh health accepted: " + relay.relay_id);
    }

    AdaptiveRouteAllocator allocator{};

    const auto candidate = allocator.select(
        evaluation,
        steady_clock::now(),
        seconds{30},
        3,
        {});

    check(candidate.has_value(),
        "Eligible dynamic route exists");

    check(!controller.allocate_native_initial(
        "session-one", forward, 41001,
        evaluation, unavailable_policy, 3),
        "Unavailable Policy prevents forward allocation");

    check(!controller.allocate_native_initial(
        "session-one", returning, 41002,
        evaluation, unavailable_policy, 3),
        "Unavailable Policy prevents return allocation");

    check(!controller.allocate_native_initial(
        "session-two", forward, 41003,
        evaluation, unavailable_policy, 4),
        "Unavailable Policy prevents second-session allocation");

    check(!controller.native_allocation(
        "session-one", forward).has_value(),
        "Denied forward allocation not retained");

    check(!controller.native_allocation(
        "session-one", returning).has_value(),
        "Denied return allocation not retained");

    check(!controller.native_allocation(
        "session-two", forward).has_value(),
        "Denied second-session allocation not retained");

    aegis::crypto::Ed25519KeyPair ed{};
    aegis::crypto::MlDsa65KeyPair pq{};

    if (!aegis::crypto::ed25519_generate_key_pair(ed) ||
        !aegis::crypto::ml_dsa_65_generate_key_pair(pq)) {
        std::cerr << "FAIL: Ephemeral issuer key generation\n";
        return EXIT_FAILURE;
    }

    SignedExtensionGrantV1 grant{};

    check(!controller.issue_owned_native_grant(
        "session-one", forward,
        evaluation, 0, "test-issuer", false,
        ed.private_key, pq.private_key, grant),
        "No forward grant without owned allocation");

    check(!controller.issue_owned_native_grant(
        "session-one", returning,
        evaluation, 0, "test-issuer", true,
        ed.private_key, pq.private_key, grant),
        "No return grant without owned allocation");

    check(!controller.issue_owned_native_grant(
        "unknown-session", forward,
        evaluation, 0, "test-issuer", false,
        ed.private_key, pq.private_key, grant),
        "Unknown session cannot obtain grant");

    std::cout << "\nPassed: " << passed
              << "\nFailed: " << failed << '\n';

    return failed == 0
        ? EXIT_SUCCESS
        : EXIT_FAILURE;
}
