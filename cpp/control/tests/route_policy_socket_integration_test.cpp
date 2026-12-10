#include <aegis/control/controller_policy_client.hpp>
#include <aegis/control/route_protocol_v2.hpp>
#include <aegis/control/route_evaluation_service.hpp>
#include <aegis/control/service_status_socket.hpp>

#include <array>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <functional>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <cerrno>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

namespace {

using namespace aegis::control;
using Clock = std::chrono::steady_clock;

volatile sig_atomic_t running = 1;

void stop_handler(int) {
    running = 0;
}

RelayRecord relay(
    const char* id,
    RelayDomain domain)
{
    RelayRecord record{};
    record.relay_id = id;
    record.domain = domain;
    record.ipv4_address = "127.0.0.1";
    record.state = RelayAdministrativeState::enabled;
    return record;
}

bool seed(RouteEvaluationService& service, bool primary_shortage) {
    RelayInventorySnapshot snapshot{};
    snapshot.generation = 1;
    snapshot.relays = {
        relay("relayA", RelayDomain::A),
        relay("relayA2", RelayDomain::A),
        relay("relayB", RelayDomain::B),
        relay("relayC", RelayDomain::C),
        relay("relayD", RelayDomain::D),
        relay("relayE", RelayDomain::E),
        relay("relayF", RelayDomain::F)
    };

    for (auto& record : snapshot.relays)
        record.instance_id = record.relay_id + "-instance";

    if (service.apply_inventory(snapshot, true) !=
        InventoryApplyResult::applied) {
        return false;
    }

    const auto now = Clock::now();

    for (const auto& record : snapshot.relays) {
        RelayHealthObservation observation{};
        observation.relay_id = record.relay_id;
        observation.status = primary_shortage && record.domain == RelayDomain::D
            ? RelayHealthStatus::unavailable : RelayHealthStatus::healthy;
        observation.observed_at = now;
        observation.round_trip_time =
            std::chrono::milliseconds(10);
        observation.instance_id = record.instance_id;

        if (!service.update_health(observation)) {
            return false;
        }
    }

    return true;
}


bool check_fail_closed_policy() {
    using namespace std::chrono;

    const auto now = Clock::now();
    bool passed = true;

    auto report = [&](const char* label, bool result) {
        std::printf(
            "%s: %s\n",
            result ? "PASS" : "FAIL",
            label);
        passed = result && passed;
    };

    {
        RouteEvaluationService service{};
        RelayInventorySnapshot snapshot{};
        snapshot.generation = 1;
        snapshot.relays = {
            relay("relayA", RelayDomain::A),
            relay("relayB", RelayDomain::B),
            relay("relayC", RelayDomain::C)
        };

        const auto result =
            service.apply_inventory(snapshot, false);

        report(
            "Unauthenticated inventory rejected",
            result == InventoryApplyResult::unauthorized_source &&
            service.inventory_generation() == 0 &&
            service.directory().size() == 0);
    }

    {
        RouteEvaluationService service{};

        if (!seed(service, /*primary_shortage=*/false)) {
            report("Health test inventory setup", false);
            return false;
        }

        RelayHealthObservation stale{};
        stale.relay_id = "relayA";
        stale.status = RelayHealthStatus::healthy;
        stale.observed_at = now - seconds(60);

        // A separate registry avoids overwriting a newer observation.
        RelayHealthRegistry registry{};
        const bool updated = registry.update(stale);

        report(
            "Stale health rejected",
            updated &&
            !registry.usable(
                "relayA", now, seconds(30)));
    }

    {
        RelayHealthRegistry registry{};
        RelayHealthObservation unavailable{};
        unavailable.relay_id = "relayA";
        unavailable.status = RelayHealthStatus::unavailable;
        unavailable.observed_at = now;

        report(
            "Unavailable relay rejected",
            registry.update(unavailable) &&
            !registry.usable(
                "relayA", now, seconds(30)));
    }

    {
        RelayHealthRegistry registry{};
        RelayHealthObservation future{};
        future.relay_id = "relayA";
        future.status = RelayHealthStatus::healthy;
        future.observed_at = now + seconds(10);

        report(
            "Future-dated health rejected",
            registry.update(future) &&
            !registry.usable(
                "relayA", now, seconds(30)));
    }


    // Evaluate complete routes, not just registry predicates.
    const RouteCandidate candidate{{
        "relayA", "relayB", "relayC"
    }};

    for (const auto status_case : {
        RelayHealthStatus::unavailable,
        RelayHealthStatus::unknown
    }) {
        RouteEvaluationService service{};
        RelayInventorySnapshot snapshot{};
        snapshot.generation = 1;
        snapshot.relays = {
            relay("relayA", RelayDomain::A),
            relay("relayB", RelayDomain::B),
            relay("relayC", RelayDomain::C)
        };

        bool setup =
            service.apply_inventory(snapshot, true) ==
            InventoryApplyResult::applied;

        for (const auto& record : snapshot.relays) {
            RelayHealthObservation observation{};
            observation.relay_id = record.relay_id;
            observation.status =
                record.relay_id == "relayA"
                    ? status_case
                    : RelayHealthStatus::healthy;
            observation.observed_at = now;

            setup = service.update_health(observation) && setup;
        }

        const auto result = service.evaluate(
            candidate, now, seconds(30));

        const bool rejected =
            setup &&
            result.decision ==
                RouteDecision::relay_not_eligible;

        report(
            status_case == RelayHealthStatus::unavailable
                ? "Policy rejects unavailable relay"
                : "Policy rejects unknown health status",
            rejected);
    }

    {
        RouteEvaluationService service{};
        RelayInventorySnapshot snapshot{};
        snapshot.generation = 1;
        snapshot.relays = {
            relay("relayA", RelayDomain::A),
            relay("relayB", RelayDomain::B),
            relay("relayC", RelayDomain::C)
        };

        bool setup =
            service.apply_inventory(snapshot, true) ==
            InventoryApplyResult::applied;

        for (const auto& record : snapshot.relays) {
            RelayHealthObservation observation{};
            observation.relay_id = record.relay_id;
            observation.status = RelayHealthStatus::healthy;
            observation.observed_at =
                record.relay_id == "relayA"
                    ? now - seconds(60)
                    : now;

            setup = service.update_health(observation) && setup;
        }

        const auto result = service.evaluate(
            candidate, now, seconds(30));

        report(
            "Policy rejects stale relay health",
            setup &&
            result.decision ==
                RouteDecision::relay_not_eligible);
    }

    return passed;
}

template <std::size_t ResponseSize>
bool exchange(
    const std::string& path,
    const std::vector<std::uint8_t>& request,
    std::array<std::uint8_t, ResponseSize>& response)
{
    int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return false;

    timeval timeout{};
    timeout.tv_sec = 3;

    if (::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO,
                     &timeout, sizeof(timeout)) != 0 ||
        ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO,
                     &timeout, sizeof(timeout)) != 0) {
        ::close(fd);
        return false;
    }

    sockaddr_un address{};
    address.sun_family = AF_UNIX;

    if (path.size() >= sizeof(address.sun_path)) {
        ::close(fd);
        return false;
    }

    std::memcpy(
        address.sun_path,
        path.c_str(),
        path.size() + 1);

    if (::connect(
            fd,
            reinterpret_cast<sockaddr*>(&address),
            sizeof(address)) != 0) {
        ::close(fd);
        return false;
    }

    std::size_t sent = 0;

    while (sent < request.size()) {
        const auto n = ::send(
            fd,
            request.data() + sent,
            request.size() - sent,
            MSG_NOSIGNAL);

        if (n > 0) {
            sent += static_cast<std::size_t>(n);
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            ::close(fd);
            return false;
        }
    }

    if (::shutdown(fd, SHUT_WR) != 0) {
        ::close(fd);
        return false;
    }

    std::size_t received = 0;

    while (received < response.size()) {
        const auto n = ::recv(
            fd,
            response.data() + received,
            response.size() - received,
            0);

        if (n > 0) {
            received += static_cast<std::size_t>(n);
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            ::close(fd);
            return false;
        }
    }

    std::uint8_t extra = 0;
    const auto trailing = ::recv(fd, &extra, 1, 0);

    ::close(fd);
    return trailing == 0;
}

std::vector<std::uint8_t> legacy_request(
    const std::array<std::string, 3>& ids)
{
    std::vector<std::uint8_t> result{
        'A', 'G', 'P', '1', 1, 1, 0, 0
    };

    for (const auto& id : ids) {
        std::array<std::uint8_t, 32> slot{};
        if (id.empty() || id.size() >= slot.size()) {
            return {};
        }

        std::memcpy(slot.data(), id.data(), id.size());
        result.insert(
            result.end(), slot.begin(), slot.end());
    }

    return result;
}

bool check(
    const char* label,
    const std::string& path,
    const std::vector<std::uint8_t>& request,
    std::uint8_t version,
    RouteDecision decision)
{
    std::array<std::uint8_t, 8> response{};

    if (!exchange(path, request, response)) {
        std::printf(
            "FAIL: %s — incomplete response\n", label);
        return false;
    }

    const std::array<std::uint8_t, 8> expected{
        'A', 'G', 'P', 'R',
        version,
        1,
        static_cast<std::uint8_t>(decision),
        0
    };

    if (response != expected) {
        std::printf(
            "FAIL: %s — received:", label);

        for (auto byte : response) {
            std::printf(" %02X", byte);
        }

        std::puts("");
        return false;
    }

    std::printf("PASS: %s\n", label);
    return true;
}

bool check_reserve_socket(const std::string& path, const std::string& window_path)
{
    const std::vector<std::string> relays{"relayA", "relayB", "relayC", "relayE"};
    const auto route = protocol::encode_request(relays);
    std::vector<std::uint8_t> request(reserve_route_request.begin(), reserve_route_request.end());
    request.insert(request.end(), {0, 0, 0, 0, 0, 0, 0, 1});
    request.insert(request.end(), route.begin(), route.end());

    const auto check_reply = [&](const char* label, const auto& request_bytes,
                                 std::optional<ReserveRouteApproval> expected) {
        std::array<std::uint8_t, 24> reply{};
        const bool matched = exchange(path, request_bytes, reply) &&
                             reply == encode_reserve_route_reply(expected);
        std::printf("%s: %s\n", matched ? "PASS" : "FAIL", label);
        return matched;
    };
    const auto now = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count());
    const ControllerPolicyClient client(path);
    const auto check_approval = [&](const char* label, std::uint64_t generation,
                                    std::uint64_t client_time,
                                    std::optional<ReserveRouteApproval> expected) {
        const auto approval = client.approve_reserve(relays, generation, client_time);
        const bool matched = expected
            ? approval && approval->inventory_generation == expected->inventory_generation &&
              approval->expires_at == expected->expires_at
            : !approval;
        std::printf("%s: %s\n", matched ? "PASS" : "FAIL", label);
        return matched;
    };
    const auto write_window = [&](std::uint64_t expires_at) {
        std::ofstream file(window_path, std::ios::trunc);
        file << "version=1\ninventory_generation=1\nissued_at=" << now - 1
             << "\nexpires_at=" << expires_at << '\n';
        file.close();
        return bool(file);
    };

    bool passed = check_reply("reserve denied without a window", request, std::nullopt);
    passed = check_approval("reserve client rejects Policy denial", 1, now, std::nullopt) &&
             passed;
    const auto expires = now + 50;
    if (!write_window(expires))
        return false;
    passed = check_reply("reserve authorized for current generation and expiry", request,
                         ReserveRouteApproval{1, expires}) && passed;
    passed = check_approval("reserve client accepts generation and expiry", 1, now,
                            ReserveRouteApproval{1, expires}) && passed;
    passed = check_approval("reserve client rejects deadline at local expiry", 1, expires,
                            std::nullopt) && passed;
    passed = check_approval("reserve client rejects approval beyond local 300-second bound", 1,
                            expires - 301, std::nullopt) && passed;
    passed = check("ordinary AGP2 still rejects E/F with reserve window open",
                   path, route, 2, RouteDecision::relay_not_eligible) && passed;
    auto stale_generation = request;
    stale_generation[15] = 2;
    passed = check_reply("reserve denied for mismatched generation",
                         stale_generation, std::nullopt) && passed;
    passed = check_approval("reserve client rejects request for mismatched generation", 2, now,
                            std::nullopt) && passed;
    if (!write_window(now))
        return false;
    passed = check_reply("reserve denied at expiry", request, std::nullopt) && passed;
    if (::unlink(window_path.c_str()) != 0)
        return false;
    return check_reply("reserve denied after removing the window", request, std::nullopt) && passed;
}

} // namespace

int main(int argc, char** argv) {
    if (::geteuid() != 10001) {
        std::fprintf(
            stderr,
            "ERROR: requires UID 10001\n");
        return 77;
    }

    const bool reserve_fixture = argc == 2 && std::string_view(argv[1]) == "--reserve";
    if (argc != 1 && !reserve_fixture)
        return 1;

    if (!check_fail_closed_policy()) {
        return 1;
    }

    char directory[] = "/tmp/aegis-agp-positive-XXXXXX";

    if (::mkdtemp(directory) == nullptr) {
        std::perror("mkdtemp");
        return 1;
    }

    const std::string path =
        std::string(directory) + "/policy.sock";
    const std::string window_path = std::string(directory) + "/reserve.conf";

    const pid_t child = ::fork();

    if (child < 0) {
        std::perror("fork");
        ::rmdir(directory);
        return 1;
    }

    if (child == 0) {
        struct sigaction action{};
        action.sa_handler = stop_handler;
        ::sigemptyset(&action.sa_mask);
        ::sigaction(SIGTERM, &action, nullptr);

        RouteEvaluationService service{};

        if (!seed(service, reserve_fixture)) {
            std::fprintf(stderr, "FAIL: inventory seeding\n");
            std::_Exit(1);
        }

        std::function<std::optional<ReserveAuthorizationWindow>()> read_window;
        if (reserve_fixture) {
            read_window = [&] {
                std::ifstream file(window_path);
                const std::string contents{std::istreambuf_iterator<char>(file),
                                           std::istreambuf_iterator<char>()};
                return parse_reserve_authorization(contents);
            };
        }
        const bool ok = serve_status_socket(path, running, &service, {}, {}, {}, read_window);

        std::_Exit(ok ? 0 : 1);
    }

    bool ready = false;

    for (int i = 0; i < 100; ++i) {
        struct stat st{};

        if (::lstat(path.c_str(), &st) == 0 &&
            S_ISSOCK(st.st_mode)) {
            ready = true;
            break;
        }

        std::this_thread::sleep_for(
            std::chrono::milliseconds(20));
    }

    bool passed = ready;

    if (!ready) {
        std::puts("FAIL: listener did not start");
    } else if (reserve_fixture) {
        passed = check_reserve_socket(path, window_path);
    } else {
        using protocol::encode_request;

        const auto three = std::vector<std::string>{
            "relayA", "relayB", "relayC"
        };

        const auto four = std::vector<std::string>{
            "relayA", "relayB", "relayC", "relayD"
        };

        passed =
            check("AGP2 three-hop approved",
                  path, encode_request(three),
                  2, RouteDecision::approved) && passed;

        passed =
            check("AGP2 four-hop approved",
                  path, encode_request(four),
                  2, RouteDecision::approved) && passed;

        passed =
            check("AGP1 three-hop approved",
                  path,
                  legacy_request({
                      "relayA", "relayB", "relayC"
                  }),
                  1, RouteDecision::approved) && passed;

        passed =
            check("AGP2 duplicate domain rejected",
                  path,
                  encode_request({
                      "relayA", "relayA2", "relayB"
                  }),
                  2, RouteDecision::duplicate_domain) && passed;

        passed =
            check("AGP2 unknown relay rejected",
                  path,
                  encode_request({
                      "relayA", "relayB", "missing"
                  }),
                  2, RouteDecision::unknown_relay) && passed;

        passed =
            check("AGP2 emergency domain E rejected",
                  path,
                  encode_request({
                      "relayA", "relayB", "relayE"
                  }),
                  2, RouteDecision::relay_not_eligible) && passed;

        passed =
            check("AGP2 emergency domain F rejected",
                  path,
                  encode_request({
                      "relayA", "relayB", "relayF"
                  }),
                  2, RouteDecision::relay_not_eligible) && passed;

        ControllerPolicyClient client(path);

        passed = client.approve(three) && passed;
        std::puts(passed
            ? "PASS: Controller AGP2 three-hop approval"
            : "FAIL: Controller AGP2 three-hop approval");

        const bool four_approved = client.approve(four);
        passed = four_approved && passed;

        std::puts(four_approved
            ? "PASS: Controller AGP2 four-hop approval"
            : "FAIL: Controller AGP2 four-hop approval");
    }

    if (::kill(child, SIGTERM) != 0) {
        std::perror("kill");
        passed = false;
    }

    int status = 0;

    if (::waitpid(child, &status, 0) < 0 ||
        !WIFEXITED(status) ||
        WEXITSTATUS(status) != 0) {
        std::puts("FAIL: listener shutdown");
        passed = false;
    }

    ::unlink(path.c_str());
    ::unlink(window_path.c_str());
    ::rmdir(directory);

    std::puts(passed
        ? "PASS: AGP positive authorization integration"
        : "FAIL: AGP positive authorization integration");

    return passed ? 0 : 1;
}
