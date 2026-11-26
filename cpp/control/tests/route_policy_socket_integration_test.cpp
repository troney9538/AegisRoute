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
#include <string>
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

bool seed(RouteEvaluationService& service) {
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

    if (service.apply_inventory(snapshot, true) !=
        InventoryApplyResult::applied) {
        return false;
    }

    const auto now = Clock::now();

    for (const auto& record : snapshot.relays) {
        RelayHealthObservation observation{};
        observation.relay_id = record.relay_id;
        observation.status = RelayHealthStatus::healthy;
        observation.observed_at = now;
        observation.round_trip_time =
            std::chrono::milliseconds(10);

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

        if (!seed(service)) {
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

bool exchange(
    const std::string& path,
    const std::vector<std::uint8_t>& request,
    std::array<std::uint8_t, 8>& response)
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

} // namespace

int main() {
    if (::geteuid() != 10001) {
        std::fprintf(
            stderr,
            "ERROR: requires UID 10001\n");
        return 77;
    }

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

        if (!seed(service)) {
            std::fprintf(stderr, "FAIL: inventory seeding\n");
            std::_Exit(1);
        }

        const bool ok =
            serve_status_socket(path, running, &service);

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
    ::rmdir(directory);

    std::puts(passed
        ? "PASS: AGP positive authorization integration"
        : "FAIL: AGP positive authorization integration");

    return passed ? 0 : 1;
}
