#include <aegis/control/controller_circuit_lifecycle.hpp>
#include "../../client/src/native_credential_admission.hpp"
#include "../../client/src/native_credential_ipc_test.hpp"

#include <aegis/control/service_status_socket.hpp>
#include <algorithm>
#include <chrono>
#include <csignal>
#include <fstream>
#include <iterator>
#include <thread>
#include <sys/stat.h>
#include <sys/wait.h>
#include <cstdlib>
#include <iostream>
#include <string>
#include <unistd.h>

using namespace aegis::control;

namespace {
volatile sig_atomic_t running = 1;

void stop_handler(int)
{
    running = 0;
}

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

pid_t start_policy_fixture(const std::string& socket_path,
                           const RouteEvaluationService& evaluation,
                           const std::string& window_path)
{
    const pid_t child = ::fork();
    if (child != 0)
        return child;

    struct sigaction action{};
    action.sa_handler = stop_handler;
    ::sigemptyset(&action.sa_mask);
    ::sigaction(SIGTERM, &action, nullptr);

    const auto read_reserve_window = [&] {
        std::ifstream file(window_path);
        const std::string contents{std::istreambuf_iterator<char>(file),
                                   std::istreambuf_iterator<char>()};
        return parse_reserve_authorization(contents);
    };
    const bool ok = serve_status_socket(socket_path, running, &evaluation,
                                       {}, {}, {}, read_reserve_window);
    std::_Exit(ok ? 0 : 1);
}

bool policy_fixture_ready(const std::string& socket_path)
{
    for (int i = 0; i < 100; ++i) {
        struct stat st{};
        if (::lstat(socket_path.c_str(), &st) == 0 && S_ISSOCK(st.st_mode))
            return true;
        std::this_thread::sleep_for(std::chrono::milliseconds{20});
    }
    return false;
}

void stop_policy_fixture(pid_t child, const std::string& socket_path)
{
    ::kill(child, SIGTERM);
    int child_status = 0;
    check(::waitpid(child, &child_status, 0) == child &&
          WIFEXITED(child_status) && WEXITSTATUS(child_status) == 0,
          "Isolated Policy listener stopped");
    ::unlink(socket_path.c_str());
}

void exercise_owned_credentials(
    ControllerCircuitLifecycle& controller,
    const RouteEvaluationService& evaluation,
    const ControllerPolicyClient& policy,
    const std::string& session,
    CircuitDirection direction,
    bool ipv6,
    const aegis::crypto::Ed25519KeyPair& allocation_ed,
    const aegis::crypto::MlDsa65KeyPair& allocation_pq,
    const aegis::crypto::Ed25519KeyPair& grant_ed,
    const aegis::crypto::MlDsa65KeyPair& grant_pq)
{
    const auto allocation = controller.native_allocation(session, direction);
    check(allocation.has_value(), "Credential assembly uses retained allocation");
    if (!allocation)
        return;

    check(!controller.discard_unallocated_pending(session, direction),
          "Pending enrollment cleanup cannot erase an owned allocation");

    const auto& route = allocation->selection.route.relay_ids;
    std::vector<NativeRelayTrustContext> trust{};
    for (const auto& id : route) {
        const auto* relay = evaluation.directory().find(id);
        if (!relay) {
            check(false, "Credential assembly Directory lookup");
            return;
        }
        NativeRelayTrustContext item{};
        item.issuer_key_id = "test-issuer";
        item.relay_id = relay->relay_id;
        item.relay_instance_id = relay->instance_id;
        item.inventory_generation = evaluation.inventory_generation();
        item.allocation_issuer_keys = {
            allocation_ed.public_key, allocation_pq.public_key
        };
        item.grant_issuer_keys = {
            grant_ed.public_key, grant_pq.public_key
        };
        trust.push_back(std::move(item));
    }

    NativeTerminalTrustContext terminal{};
    terminal.relay = trust.back();
    terminal.boundary = direction == CircuitDirection::forward
        ? NativeBoundary::exit : NativeBoundary::edge;
    terminal.boundary_id = direction == CircuitDirection::forward
        ? "ASSEMBLY-EXIT" : "ASSEMBLY-EDGE";
    terminal.boundary_instance_id = "assembly-boundary-instance";
    terminal.boundary_address =
        ipv6 ? "2001:db8::30" : "192.0.2.30";
    terminal.boundary_port = 7000;

    aegis::crypto::Ed25519KeyPair initiator_ed{};
    aegis::crypto::MlDsa65KeyPair initiator_pq{};
    const bool keys_ready =
        aegis::crypto::ed25519_generate_key_pair(initiator_ed) &&
        aegis::crypto::ml_dsa_65_generate_key_pair(initiator_pq);
    check(keys_ready, "Assembly initiator hybrid keys generated");
    if (!keys_ready)
        return;

    const aegis::crypto::HybridPublicKeys initiator_keys{
        initiator_ed.public_key, initiator_pq.public_key
    };
    const std::string initiator = "ASSEMBLY-INITIATOR";
    NativeCredentialSet credentials{};

    const auto issue = [&](const std::string& owner,
                           const ControllerPolicyClient& active_policy,
                           const auto& pinned,
                           NativeCredentialSet& result) {
        return issue_owned_native_credentials(
            controller, owner, direction, evaluation, active_policy,
            pinned, terminal, initiator, initiator_keys, ipv6,
            allocation_ed.private_key, allocation_pq.private_key,
            grant_ed.private_key, grant_pq.private_key, result);
    };

    const bool issued = issue(session, policy, trust, credentials);
    check(issued, "Controller assembles owned signed credential set");
    if (!issued)
        return;

    const auto grant_direction = direction == CircuitDirection::forward
        ? ExtensionGrantDirection::outbound
        : ExtensionGrantDirection::return_path;
    const auto now = native_credential_time();

    check(verify_native_credential_set(
        credentials, session, initiator, initiator_keys,
        grant_direction, trust, terminal, now),
        "Assembled set independently verifies");

    if (allocation->reserve_approval) {
        const auto deadline = allocation->reserve_approval->expires_at;
        check(credentials.expires_at <= deadline &&
              credentials.terminal.binding.expires_at_unix_seconds == deadline &&
              std::all_of(credentials.intermediates.begin(), credentials.intermediates.end(),
                  [deadline](const auto& hop) {
                      return hop.grant.grant.expires_at_unix_seconds <= deadline &&
                          hop.allocation.expected_binding.expires_at_unix_seconds == deadline;
                  }),
              "Signed reserve credentials and all hop authorizations end by the Policy deadline");
        check(!verify_native_credential_set(
                  credentials, session, initiator, initiator_keys,
                  grant_direction, trust, terminal, deadline),
              "Signed reserve credentials fail verification at the deadline");
    }

    check(credentials.terminal.binding.circuit_id ==
              allocation->hop_id(route.size() - 1),
          "Assembled terminal uses actual final hop-local ID");

    aegis::client::credential_fixture::exercise_ipc(
        credentials, trust,
        [&](const aegis::crypto::HybridPublicKeys& worker_keys,
            const std::array<std::uint8_t, 32>& nonce,
            NativeCredentialSet& output) {
            NativeCredentialSet candidate{};
            if (!issue_owned_native_credentials(
                    controller, session, direction, evaluation, policy,
                    trust, terminal, initiator, worker_keys, ipv6,
                    allocation_ed.private_key, allocation_pq.private_key,
                    grant_ed.private_key, grant_pq.private_key,
                    candidate))
                return false;
            candidate.delivery_nonce = nonce;
            if (!sign_native_credential_set(
                    candidate, allocation_ed.private_key,
                    allocation_pq.private_key) ||
                !verify_native_credential_set(
                    candidate, session, initiator, worker_keys,
                    grant_direction, trust, terminal,
                    native_credential_time()))
                return false;
            output = std::move(candidate);
            return true;
        }, check);

    std::vector<aegis::client::NativeClientHopPlan> plan{};
    check(aegis::client::build_native_credential_plan(
        credentials, session, initiator, initiator_keys,
        grant_direction, trust, terminal, now, plan) &&
        plan.size() == route.size(),
        "Controller assembly produces complete client plan");

    const std::vector<std::uint8_t> request{0x41, 0x47, 2, 7};
    for (std::size_t i = 0; i < route.size(); ++i) {
        std::vector<std::uint8_t> wire{};
        check(aegis::client::build_native_credential_admission(
            credentials, session, initiator, initiator_keys,
            grant_direction, trust, terminal, i, request,
            initiator_ed.private_key, initiator_pq.private_key,
            now, wire),
            "Owned credentials produce hop admission");
    }

    std::vector<std::uint8_t> before{};
    check(encode_native_credential_set_body(credentials, before),
          "Retained credential body encoded");

    auto retained = credentials;
    check(!issue("unowned-session", policy, trust, retained),
          "Unknown session cannot obtain assembled credentials");

    const ControllerPolicyClient unavailable{
        "/tmp/aegis-credential-policy-unavailable-" +
        std::to_string(::getpid()) + ".sock"
    };
    check(!issue(session, unavailable, trust, retained),
          "Unavailable Policy blocks assembled credentials");

    auto stale = trust;
    ++stale.front().inventory_generation;
    check(!issue(session, policy, stale, retained),
          "Stale Trust blocks assembled credentials");

    check(!issue_owned_native_credentials(
        controller, session, direction, evaluation, policy,
        trust, terminal, initiator, initiator_keys, ipv6,
        initiator_ed.private_key, initiator_pq.private_key,
        grant_ed.private_key, grant_pq.private_key, retained),
        "Initiator keys cannot issue Controller credential set");

    std::vector<std::uint8_t> after{};
    check(encode_native_credential_set_body(retained, after) &&
          before == after &&
          retained.signature.ed25519 == credentials.signature.ed25519 &&
          retained.signature.ml_dsa_65 == credentials.signature.ml_dsa_65,
          "Failed assembly preserves complete prior output");
}

void exercise_reserve_allocation(
    const std::string& socket_path, const std::string& window_path,
    RouteEvaluationService evaluation, RelayInventorySnapshot inventory,
    const aegis::crypto::Ed25519KeyPair& grant_ed,
    const aegis::crypto::MlDsa65KeyPair& grant_pq)
{
    ++inventory.generation;
    for (auto& relay : inventory.relays) {
        if (relay.domain == RelayDomain::D)
            relay.state = RelayAdministrativeState::disabled;
    }
    for (const auto domain : {RelayDomain::E, RelayDomain::F}) {
        const std::string id{static_cast<char>(domain), '1'};
        const auto subnet = std::to_string(static_cast<char>(domain) - 'A' + 1);
        inventory.relays.push_back({id, domain, "10.250." + subnet + ".11",
                                    "fd00:" + subnet + "::11",
                                    RelayAdministrativeState::enabled, id + "-instance-1"});
    }
    check(evaluation.apply_inventory(inventory, true) == InventoryApplyResult::applied,
          "Reserve fixture applies inventory with a four-hop primary shortage");

    const auto observed = std::chrono::steady_clock::now();
    for (const auto& relay : inventory.relays) {
        if (relay.state == RelayAdministrativeState::enabled) {
            RelayHealthObservation health{};
            health.relay_id = relay.relay_id;
            health.instance_id = relay.instance_id;
            health.status = RelayHealthStatus::healthy;
            health.observed_at = observed;
            check(evaluation.update_health(health), "Reserve fixture health: " + relay.relay_id);
        }
    }

    const auto child = start_policy_fixture(socket_path, evaluation, window_path);
    check(child > 0, "Reserve fixture starts isolated Policy");
    if (child < 0)
        return;

    const bool ready = policy_fixture_ready(socket_path);
    check(ready, "Reserve Policy listener ready");
    if (ready) {
        const ControllerPolicyClient policy{socket_path};
        ControllerCircuitLifecycle controller;
        constexpr auto forward = CircuitDirection::forward;
        check(controller.create("reserve", forward), "Reserve session created");
        check(!controller.allocate_native_initial("reserve", forward, 42001,
                  evaluation, policy, 4, true),
              "Reserve opt-in cannot allocate while the Policy window is absent");

        const auto now = native_credential_time();
        const auto expires = now + 45;
        const auto write_window = [&](std::uint64_t deadline) {
            std::ofstream window(window_path);
            window << "version=1\ninventory_generation=" << inventory.generation
                   << "\nissued_at=" << now << "\nexpires_at=" << deadline << '\n';
            window.close();
            return bool(window);
        };
        check(write_window(expires), "Reserve Policy window staged in the isolated fixture");

        check(controller.create("primary", forward) &&
              controller.allocate_native_initial("primary", forward, 42002,
                  evaluation, policy, 3, true),
              "Reserve opt-in still allocates an available primary route");
        const auto primary = controller.native_allocation("primary", forward);
        check(primary && !primary->reserve_approval &&
              primary->operating_mode() == RouteOperatingMode::normal,
              "Available primary route remains in normal operating mode");

        check(!controller.allocate_native_initial("reserve", forward, 42001,
                  evaluation, policy, 4) && !controller.native_allocation("reserve", forward),
              "A primary shortage never authorizes reserve by default");
        check(controller.allocate_native_initial("reserve", forward, 42001,
                  evaluation, policy, 4, true),
              "Explicit reserve opt-in and Policy approval close the shortage");
        const auto allocation = controller.native_allocation("reserve", forward);
        check(allocation && allocation->reserve_approval &&
              allocation->reserve_approval->inventory_generation == inventory.generation &&
              allocation->reserve_approval->expires_at == expires &&
              allocation->operating_mode() == RouteOperatingMode::emergency,
              "Reserve allocation retains generation and Policy expiry");

        if (allocation && allocation->reserve_approval) {
            const auto& relays = allocation->selection.route.relay_ids;
            check(relays.size() == 4 && std::count_if(relays.begin(), relays.end(),
                      [](const auto& id) { return id == "E1" || id == "F1"; }) == 1,
                  "Reserve allocation consumes exactly one reserve domain");
            check(allocation->policy_approved(policy, native_credential_time()),
                  "Retained reserve route revalidates during its Policy window");
            check(!allocation->policy_approved(policy, expires),
                  "Retained reserve route cannot revalidate at its expiry");

            aegis::crypto::Ed25519KeyPair allocation_ed{};
            aegis::crypto::MlDsa65KeyPair allocation_pq{};
            const bool keys_ready = aegis::crypto::ed25519_generate_key_pair(allocation_ed) &&
                                    aegis::crypto::ml_dsa_65_generate_key_pair(allocation_pq);
            check(keys_ready, "Reserve fixture allocation signing keys generated");
            if (keys_ready) {
                exercise_owned_credentials(controller, evaluation, policy, "reserve", forward,
                                           false, allocation_ed, allocation_pq, grant_ed, grant_pq);
            }

            check(write_window(expires + 30), "Replacement reserve Policy window staged");
            check(!allocation->policy_approved(policy, native_credential_time()),
                  "A replacement window cannot revalidate an earlier reserve approval");
            check(::unlink(window_path.c_str()) == 0, "Reserve Policy window removed");
            check(!allocation->policy_approved(policy, native_credential_time()),
                  "Removing the window denies retained reserve revalidation");
            check(controller.create("reserve-after-removal", forward) &&
                  !controller.allocate_native_initial("reserve-after-removal", forward, 42003,
                      evaluation, policy, 4, true),
                  "Removing the window also denies new opt-in allocations");
        }
    }
    stop_policy_fixture(child, socket_path);
    ::unlink(window_path.c_str());
}

}

int main()
{
    using namespace std::chrono;

    if (::geteuid() != 10001) {
        std::cerr << "Requires service UID 10001\n";
        return 77;
    }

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


    char directory[] = "/tmp/aegis-native-positive-XXXXXX";

    if (::mkdtemp(directory) == nullptr) {
        std::perror("mkdtemp");
        return EXIT_FAILURE;
    }

    const std::string socket_path =
        std::string(directory) + "/policy.sock";

    const std::string window_path = std::string(directory) + "/reserve.conf";
    const pid_t child = start_policy_fixture(socket_path, evaluation, window_path);

    if (child < 0) {
        ::rmdir(directory);
        return EXIT_FAILURE;
    }

    const bool ready = policy_fixture_ready(socket_path);

    check(ready, "Isolated Policy listener ready");

    if (ready) {
        const ControllerPolicyClient policy{socket_path};

        check(controller.allocate_native_initial(
            "session-one", forward, 41001,
            evaluation, policy, 3),
            "Policy-approved forward allocation");

        check(controller.allocate_native_initial(
            "session-one", returning, 41002,
            evaluation, policy, 3),
            "Policy-approved independent return allocation");

        check(!controller.allocate_native_initial(
            "session-two", forward, 41001,
            evaluation, policy, 3),
            "Duplicate wire circuit ID rejected");

        check(controller.allocate_native_initial(
            "session-two", forward, 41003,
            evaluation, policy, 4),
            "Second session receives four-hop allocation");

        check(!controller.allocate_native_initial(
            "session-one", forward, 41004,
            evaluation, policy, 3),
            "Existing session allocation cannot be overwritten");

        const auto f = controller.native_allocation(
            "session-one", forward);

        const auto r = controller.native_allocation(
            "session-one", returning);

        const auto s = controller.native_allocation(
            "session-two", forward);

        check(f.has_value(), "Forward allocation retained");
        check(r.has_value(), "Return allocation retained");
        check(s.has_value(), "Second session allocation retained");

        if (f && r && s) {
            check(f->circuit_id == 41001,
                "Forward circuit ID preserved");

            check(r->circuit_id == 41002,
                "Return circuit ID preserved");

            check(s->circuit_id == 41003,
                "Second session circuit ID preserved");

            check(f->selection.route.relay_ids !=
                  r->selection.route.relay_ids,
                "Forward and return routes differ");

            unsigned overlap = 0;

            for (const auto& relay :
                 f->selection.route.relay_ids) {
                const auto& reverse =
                    r->selection.route.relay_ids;

                if (std::find(
                        reverse.begin(),
                        reverse.end(),
                        relay) != reverse.end()) {
                    ++overlap;
                }
            }

            check(overlap == 0,
                "No relay overlap when alternatives exist");

            auto print_route = [](const char* label,
                                  const auto& allocation) {
                std::cout << label << ": ";
                for (const auto& relay :
                     allocation.selection.route.relay_ids) {
                    std::cout << relay << ' ';
                }
                std::cout << '\n';
            };

            print_route("FORWARD", *f);
            print_route("RETURN", *r);
            print_route("SECOND SESSION", *s);

            aegis::crypto::Ed25519KeyPair allocation_ed{};
            aegis::crypto::MlDsa65KeyPair allocation_pq{};

            const bool allocation_keys_ready =
                aegis::crypto::ed25519_generate_key_pair(
                    allocation_ed) &&
                aegis::crypto::ml_dsa_65_generate_key_pair(
                    allocation_pq);

            check(allocation_keys_ready,
                  "Independent allocation signing keys");

            if (allocation_keys_ready) {

                for (bool ipv6 : {false, true}) {
                    exercise_owned_credentials(
                        controller, evaluation, policy,
                        "session-one", forward, ipv6,
                        allocation_ed, allocation_pq, ed, pq);
                    exercise_owned_credentials(
                        controller, evaluation, policy,
                        "session-one", returning, ipv6,
                        allocation_ed, allocation_pq, ed, pq);
                    exercise_owned_credentials(
                        controller, evaluation, policy,
                        "session-two", forward, ipv6,
                        allocation_ed, allocation_pq, ed, pq);
                }

                for (const auto direction :
                     {forward, returning}) {

                    const auto allocation =
                        controller.native_allocation(
                            "session-one", direction);

                    if (!allocation) {
                        check(false,
                              "Owned allocation unavailable");
                        continue;
                    }

                    const auto& route =
                        allocation->selection.route.relay_ids;

                    for (std::size_t hop = 0;
                         hop + 1 < route.size(); ++hop) {

                        const auto* local =
                            evaluation.directory().find(
                                route[hop]);

                        if (!local) {
                            check(false,
                                  "Local relay unavailable");
                            continue;
                        }

                        for (bool ipv6 : {false, true}) {

                            SignedNativeAllocationContext context{};

                            const bool context_issued =
                                controller.issue_owned_allocation_context(
                                    "session-one",
                                    direction,
                                    evaluation,
                                    hop,
                                    "test-issuer",
                                    ipv6,
                                    allocation_ed.private_key,
                                    allocation_pq.private_key,
                                    context);

                            check(context_issued,
                                  "Controller-owned context issued");

                            if (!context_issued) {
                                continue;
                            }

                            NativeRelayTrustContext trusted{};

                            trusted.issuer_key_id =
                                "test-issuer";

                            trusted.relay_id =
                                local->relay_id;

                            trusted.relay_instance_id =
                                local->instance_id;

                            trusted.inventory_generation =
                                evaluation.inventory_generation();

                            trusted.allocation_issuer_keys.ed25519 =
                                allocation_ed.public_key;

                            trusted.allocation_issuer_keys.ml_dsa_65 =
                                allocation_pq.public_key;

                            trusted.grant_issuer_keys.ed25519 =
                                ed.public_key;

                            trusted.grant_issuer_keys.ml_dsa_65 =
                                pq.public_key;

                            const auto now =
                                static_cast<std::uint64_t>(
                                    std::chrono::duration_cast<
                                        std::chrono::seconds>(
                                        std::chrono::system_clock::now()
                                            .time_since_epoch()
                                    ).count());

                            const auto verified =
                                VerifiedNativeAllocationContext::verify(
                                    context, trusted, now);

                            check(verified.has_value(),
                                  "Relay verifies independent context");

                            if (!verified) {
                                continue;
                            }

                            SignedExtensionGrantV1 grant{};

                            const bool grant_issued =
                                controller.issue_owned_native_grant(
                                    "session-one",
                                    direction,
                                    evaluation,
                                    hop,
                                    "test-issuer",
                                    ipv6,
                                    ed.private_key,
                                    pq.private_key,
                                    grant);

                            check(grant_issued,
                                  "Matching owned grant issued");

                            if (!grant_issued) {
                                continue;
                            }

                            check(
                                verified->authorize(
                                    grant,
                                    allocation->hop_id(hop),
                                    now),
                                "Relay authorizes retained allocation");

                            check(
                                !verified->authorize(
                                    grant,
                                    allocation->hop_id(hop) + 100,
                                    now),
                                "Cross-circuit authorization rejected");

                            auto wrong_trust = trusted;

                            wrong_trust.relay_instance_id =
                                "unauthorized-instance";

                            check(
                                !VerifiedNativeAllocationContext::verify(
                                    context,
                                    wrong_trust,
                                    now),
                                "Wrong runtime instance rejected");

                            wrong_trust = trusted;
                            ++wrong_trust.inventory_generation;

                            check(
                                !VerifiedNativeAllocationContext::verify(
                                    context,
                                    wrong_trust,
                                    now),
                                "Stale inventory context rejected");
                        }
                    }


                    // Terminal authorization must belong to the
                    // actual final relay of the owned allocation.

                    const auto* terminal_relay =
                        evaluation.directory().find(route.back());

                    if (!terminal_relay) {
                        check(false, "Selected terminal relay unavailable");
                        continue;
                    }

                    NativeTerminalTrustContext terminal_trust{};

                    terminal_trust.relay.issuer_key_id =
                        "test-issuer";

                    terminal_trust.relay.relay_id =
                        terminal_relay->relay_id;

                    terminal_trust.relay.relay_instance_id =
                        terminal_relay->instance_id;

                    terminal_trust.relay.inventory_generation =
                        evaluation.inventory_generation();

                    terminal_trust.relay.allocation_issuer_keys.ed25519 =
                        allocation_ed.public_key;

                    terminal_trust.relay.allocation_issuer_keys.ml_dsa_65 =
                        allocation_pq.public_key;

                    terminal_trust.relay.grant_issuer_keys.ed25519 =
                        ed.public_key;

                    terminal_trust.relay.grant_issuer_keys.ml_dsa_65 =
                        pq.public_key;

                    terminal_trust.boundary =
                        direction == forward
                            ? NativeBoundary::exit
                            : NativeBoundary::edge;

                    // Synthetic boundary records for isolated tests.
                    // These are not operational topology assignments.

                    terminal_trust.boundary_id =
                        direction == forward
                            ? "TEST-EXIT"
                            : "TEST-EDGE";

                    terminal_trust.boundary_instance_id =
                        terminal_trust.boundary_id + "-instance";

                    terminal_trust.boundary_address =
                        direction == forward
                            ? "192.0.2.10"
                            : "2001:db8::10";

                    terminal_trust.boundary_port = 7000;

                    SignedNativeTerminalAuthorization terminal_auth{};

                    const auto issue_terminal =
                        [&](const std::string& session,
                            std::size_t hop,
                            const NativeTerminalTrustContext& trust,
                            SignedNativeTerminalAuthorization& output) {
                            return controller.issue_owned_terminal_authorization(
                                session,
                                direction,
                                evaluation,
                                hop,
                                trust,
                                allocation_ed.private_key,
                                allocation_pq.private_key,
                                output);
                        };

                    check(
                        issue_terminal(
                            "session-one",
                            route.size() - 1,
                            terminal_trust,
                            terminal_auth),
                        "Controller issues owned terminal authorization");

                    const auto terminal_now =
                        static_cast<std::uint64_t>(
                            duration_cast<seconds>(
                                system_clock::now().time_since_epoch()
                            ).count());

                    const auto terminal_direction =
                        direction == forward
                            ? ExtensionGrantDirection::outbound
                            : ExtensionGrantDirection::return_path;

                    check(
                        verify_native_terminal_authorization(
                            terminal_auth,
                            terminal_trust,
                            allocation->hop_id(route.size() - 1),
                            terminal_direction,
                            terminal_now),
                        "Owned terminal independently authenticated");

                    check(
                        terminal_auth.binding.relay_id == route.back() &&
                        terminal_auth.binding.circuit_id ==
                            allocation->hop_id(route.size() - 1) &&
                        terminal_auth.binding.direction ==
                            terminal_direction,
                        "Terminal bound to actual dynamic allocation");

                    std::vector<std::uint8_t> terminal_wire{};

                    check(
                        encode_native_terminal_wire(
                            terminal_auth, terminal_wire),
                        "Controller terminal authorization serialized");

                    SignedNativeTerminalAuthorization decoded_terminal{};

                    check(
                        verify_native_terminal_wire(
                            terminal_wire,
                            terminal_trust,
                            allocation->hop_id(route.size() - 1),
                            terminal_direction,
                            terminal_now,
                            decoded_terminal),
                        "Controller terminal wire independently verified");

                    auto rejected = terminal_auth;

                    check(
                        !issue_terminal(
                            "session-one",
                            0,
                            terminal_trust,
                            rejected),
                        "Intermediate relay cannot obtain terminal authorization");

                    check(
                        !issue_terminal(
                            "unknown-session",
                            route.size() - 1,
                            terminal_trust,
                            rejected),
                        "Unknown session cannot obtain terminal authorization");

                    auto wrong_terminal_trust = terminal_trust;
                    ++wrong_terminal_trust.relay.inventory_generation;

                    check(
                        !issue_terminal(
                            "session-one",
                            route.size() - 1,
                            wrong_terminal_trust,
                            rejected),
                        "Stale terminal inventory context rejected");

                    wrong_terminal_trust = terminal_trust;
                    wrong_terminal_trust.relay.relay_instance_id =
                        "unauthorized-instance";

                    check(
                        !issue_terminal(
                            "session-one",
                            route.size() - 1,
                            wrong_terminal_trust,
                            rejected),
                        "Incorrect terminal relay instance rejected");

                    wrong_terminal_trust = terminal_trust;
                    wrong_terminal_trust.boundary =
                        direction == forward
                            ? NativeBoundary::edge
                            : NativeBoundary::exit;

                    check(
                        !issue_terminal(
                            "session-one",
                            route.size() - 1,
                            wrong_terminal_trust,
                            rejected),
                        "Incorrect directional boundary rejected");

                    check(
                        !controller.issue_owned_terminal_authorization(
                            "session-one",
                            direction,
                            evaluation,
                            route.size() - 1,
                            terminal_trust,
                            ed.private_key,
                            pq.private_key,
                            rejected),
                        "Incorrect terminal issuer keys rejected");

                    std::vector<std::uint8_t> retained_terminal_wire{};

                    check(
                        encode_native_terminal_wire(
                            rejected, retained_terminal_wire) &&
                        retained_terminal_wire == terminal_wire,
                        "Rejected issuance preserves original authorization");


                    aegis::crypto::Ed25519KeyPair terminal_peer_ed{};
                    aegis::crypto::MlDsa65KeyPair terminal_peer_pq{};

                    const bool terminal_peer_ready =
                        aegis::crypto::ed25519_generate_key_pair(
                            terminal_peer_ed) &&
                        aegis::crypto::ml_dsa_65_generate_key_pair(
                            terminal_peer_pq);

                    check(
                        terminal_peer_ready,
                        "Independent terminal initiator credentials generated");

                    aegis::crypto::HybridPublicKeys terminal_peer_keys{};

                    terminal_peer_keys.ed25519 =
                        terminal_peer_ed.public_key;

                    terminal_peer_keys.ml_dsa_65 =
                        terminal_peer_pq.public_key;

                    const std::string terminal_peer_id =
                        direction == forward
                            ? "TEST-EDGE-INITIATOR"
                            : "TEST-EXIT-INITIATOR";

                    SignedNativeTerminalAuthorization combined_auth{};
                    NativeTerminalInitiatorBinding combined_owner{};

                    const auto issue_combined =
                        [&](const std::string& session,
                            std::size_t hop,
                            const NativeTerminalTrustContext& trust,
                            std::string_view identity,
                            SignedNativeTerminalAuthorization& auth,
                            NativeTerminalInitiatorBinding& owner) {
                            return controller.issue_owned_terminal_initiator(
                                session,
                                direction,
                                evaluation,
                                hop,
                                trust,
                                identity,
                                terminal_peer_keys,
                                allocation_ed.private_key,
                                allocation_pq.private_key,
                                auth,
                                owner);
                        };

                    check(
                        issue_combined(
                            "session-one",
                            route.size() - 1,
                            terminal_trust,
                            terminal_peer_id,
                            combined_auth,
                            combined_owner),
                        "Combined terminal issuance succeeds");

                    const auto combined_now =
                        static_cast<std::uint64_t>(
                            duration_cast<seconds>(
                                system_clock::now()
                                    .time_since_epoch()).count());

                    check(
                        verify_native_terminal_initiator_binding(
                            combined_owner,
                            combined_auth,
                            terminal_trust,
                            allocation->hop_id(route.size() - 1),
                            terminal_direction,
                            terminal_peer_id,
                            terminal_peer_keys,
                            combined_now),
                        "Combined Controller signatures independently verified");

                    check(
                        combined_auth.binding.relay_id == route.back() &&
                        combined_auth.binding.circuit_id ==
                            allocation->hop_id(route.size() - 1) &&
                        combined_auth.binding.direction ==
                            terminal_direction &&
                        combined_owner.initiator_id ==
                            terminal_peer_id,
                        "Combined issuance preserves dynamic circuit ownership");

                    const std::vector<std::uint8_t> terminal_request{
                        0x41, 0x45, 0x47, 0x49, 0x53
                    };

                    aegis::crypto::HybridSignature terminal_proof{};

                    check(
                        sign_native_terminal_peer_proof(
                            combined_auth.binding,
                            terminal_peer_id,
                            terminal_request,
                            terminal_peer_ed.private_key,
                            terminal_peer_pq.private_key,
                            terminal_proof),
                        "Allocated terminal initiator proves key possession");

                    check(
                        verify_bound_terminal_handshake(
                            combined_owner,
                            combined_auth,
                            terminal_trust,
                            allocation->hop_id(route.size() - 1),
                            terminal_direction,
                            terminal_peer_id,
                            terminal_peer_keys,
                            terminal_request,
                            terminal_proof,
                            combined_now),
                        "Combined Controller authorization and peer proof accepted");

                    auto modified_request = terminal_request;
                    modified_request[0] ^= 1;

                    check(
                        !verify_bound_terminal_handshake(
                            combined_owner,
                            combined_auth,
                            terminal_trust,
                            allocation->hop_id(route.size() - 1),
                            terminal_direction,
                            terminal_peer_id,
                            terminal_peer_keys,
                            modified_request,
                            terminal_proof,
                            combined_now),
                        "Combined admission rejects modified request");

                    auto denied_auth = combined_auth;
                    auto denied_owner = combined_owner;

                    check(
                        !issue_combined(
                            "unknown-session",
                            route.size() - 1,
                            terminal_trust,
                            terminal_peer_id,
                            denied_auth,
                            denied_owner),
                        "Unknown session denied combined issuance");

                    check(
                        !issue_combined(
                            "session-one",
                            0,
                            terminal_trust,
                            terminal_peer_id,
                            denied_auth,
                            denied_owner),
                        "Intermediate hop denied combined terminal issuance");

                    check(
                        !issue_combined(
                            "session-one",
                            route.size() - 1,
                            terminal_trust,
                            "",
                            denied_auth,
                            denied_owner),
                        "Empty initiator identity denied");

                    auto stale_combined_trust = terminal_trust;
                    ++stale_combined_trust.relay.inventory_generation;

                    check(
                        !issue_combined(
                            "session-one",
                            route.size() - 1,
                            stale_combined_trust,
                            terminal_peer_id,
                            denied_auth,
                            denied_owner),
                        "Stale inventory denied combined issuance");

                    check(
                        !controller.issue_owned_terminal_initiator(
                            "session-one",
                            direction,
                            evaluation,
                            route.size() - 1,
                            terminal_trust,
                            terminal_peer_id,
                            terminal_peer_keys,
                            terminal_peer_ed.private_key,
                            terminal_peer_pq.private_key,
                            denied_auth,
                            denied_owner),
                        "Initiator cannot act as Controller allocation issuer");

                    std::vector<std::uint8_t> original_auth_wire{};
                    std::vector<std::uint8_t> denied_auth_wire{};
                    std::vector<std::uint8_t> original_owner_body{};
                    std::vector<std::uint8_t> denied_owner_body{};

                    check(
                        encode_native_terminal_wire(
                            combined_auth, original_auth_wire) &&
                        encode_native_terminal_wire(
                            denied_auth, denied_auth_wire) &&
                        original_auth_wire == denied_auth_wire &&
                        encode_native_terminal_initiator_binding(
                            combined_owner, original_owner_body) &&
                        encode_native_terminal_initiator_binding(
                            denied_owner, denied_owner_body) &&
                        original_owner_body == denied_owner_body &&
                        verify_native_terminal_initiator_binding(
                            denied_owner,
                            denied_auth,
                            terminal_trust,
                            allocation->hop_id(route.size() - 1),
                            terminal_direction,
                            terminal_peer_id,
                            terminal_peer_keys,
                            combined_now),
                        "Rejected combined issuance preserves valid outputs");

                    SignedNativeAllocationContext denied{};

                    check(
                        !controller.issue_owned_allocation_context(
                            "session-one",
                            direction,
                            evaluation,
                            route.size() - 1,
                            "test-issuer",
                            false,
                            allocation_ed.private_key,
                            allocation_pq.private_key,
                            denied),
                        "Terminal extension context denied");
                }

                SignedNativeAllocationContext unknown{};

                check(
                    !controller.issue_owned_allocation_context(
                        "unknown-session",
                        forward,
                        evaluation,
                        0,
                        "test-issuer",
                        false,
                        allocation_ed.private_key,
                        allocation_pq.private_key,
                        unknown),
                    "Unknown session context denied");
            }


            for (const auto direction :
                 {forward, returning}) {

                const auto allocation =
                    controller.native_allocation(
                        "session-one", direction);

                if (!allocation) {
                    check(false, "Allocation lookup");
                    continue;
                }

                const auto& route =
                    allocation->selection.route.relay_ids;

                for (std::size_t hop = 0;
                     hop + 1 < route.size(); ++hop) {

                    for (bool ipv6 : {false, true}) {
                        SignedExtensionGrantV1 issued{};

                        check(controller.issue_owned_native_grant(
                            "session-one", direction,
                            evaluation, hop, "test-issuer",
                            ipv6, ed.private_key,
                            pq.private_key, issued),
                            "Owned extension grant issued");

                        check(
                            issued.grant.circuit_id ==
                                allocation->hop_id(hop) &&
                            issued.grant.relay_id ==
                                route[hop] &&
                            issued.grant.next_relay_id ==
                                route[hop + 1],
                            "Grant bound to retained route");

                        const auto expected_direction =
                            direction == forward
                                ? ExtensionGrantDirection::outbound
                                : ExtensionGrantDirection::return_path;

                        check(
                            issued.grant.direction ==
                                expected_direction,
                            "Grant direction preserved");
                    }
                }

                SignedExtensionGrantV1 terminal{};

                check(!controller.issue_owned_native_grant(
                    "session-one", direction,
                    evaluation, route.size() - 1,
                    "test-issuer", false,
                    ed.private_key, pq.private_key, terminal),
                    "Terminal relay cannot extend route");
            }
        }
    }

    if (ready) {
        const ControllerPolicyClient cleanup_policy{socket_path};
        const auto expired = controller.native_allocation("session-one", forward);
        check(expired.has_value(), "Cleanup fixture retains its unactivated allocation");
        check(controller.retire_unactivated_native_allocation("session-one", forward),
              "Expired enrollment releases only its unactivated allocation");
        check(controller.find("session-one", forward) == nullptr &&
              !controller.native_allocation("session-one", forward),
              "Released allocation has no remaining session route");
        check(controller.native_allocation("session-one", returning).has_value(),
              "Allocation cleanup preserves the opposite direction");
        check(controller.create("after-expiry", forward), "New session may enroll after cleanup");
        if (expired) {
            check(!controller.allocate_native_initial("after-expiry", forward, expired->hop_id(0),
                      evaluation, cleanup_policy, 3), "Expired hop circuit ID remains reserved");
        }
        check(controller.activate_initial("session-one", returning, cleanup_policy, true, true) ==
                  CircuitTransitionResult::applied, "Cleanup guard fixture activates its retained route");
        check(!controller.retire_unactivated_native_allocation("session-one", returning),
              "Enrollment cleanup cannot erase an activated allocation");

        const std::vector<std::string> first_replacement{"A1", "B1", "C1"};
        constexpr auto applied = CircuitTransitionResult::applied;
        constexpr auto denied = CircuitTransitionResult::verification_required;

        check(controller.quarantine("session-one", returning) == applied &&
              controller.begin_replacement("session-one", returning) == applied &&
              controller.stage_policy_approved_replacement_route(
                  "session-one", returning, first_replacement, cleanup_policy),
              "Quarantined circuit accepts its first replacement");
        check(controller.quarantine("session-one", returning) == applied &&
              controller.begin_replacement("session-one", returning) == applied,
              "Repeated quarantine discards the prior staged replacement");
        check(!controller.stage_adaptive_replacement_route(
                  "session-one", returning, evaluation, unavailable_policy, 4),
              "Adaptive replacement cannot stage without Policy approval");
        check(controller.stage_adaptive_replacement_route(
                  "session-one", returning, evaluation, cleanup_policy, 4),
              "Adaptive retry stages a four-hop replacement");
        check(!controller.stage_adaptive_replacement_route(
                  "session-one", returning, evaluation, cleanup_policy, 4),
              "Adaptive retry cannot overwrite the staged route");
        check(controller.route_selected(
                  "session-one", returning, unavailable_policy) == denied,
              "Replacement selection still requires Policy approval");
        check(controller.route_selected(
                  "session-one", returning, cleanup_policy) == applied &&
              controller.key_exchange_completed(
                  "session-one", returning, true, true) == applied,
              "Approved replacement advances after authenticated fresh keys");
        check(controller.activate_replacement(
                  "session-one", returning, unavailable_policy, true, true) == denied,
              "Replacement activation still requires Policy approval");
        check(controller.activate_replacement(
                  "session-one", returning, cleanup_policy, true, true) == applied,
              "Verified replacement activates after retry");
    }

    stop_policy_fixture(child, socket_path);
    exercise_reserve_allocation(socket_path, window_path, evaluation, inventory, ed, pq);
    ::rmdir(directory);

    std::cout << "\nPassed: " << passed
              << "\nFailed: " << failed << '\n';

    return failed == 0
        ? EXIT_SUCCESS
        : EXIT_FAILURE;
}
