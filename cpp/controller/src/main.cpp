#include <aegis/control/controller_circuit_lifecycle.hpp>
#include "trust_status_client.hpp"
#include "native_credential_listener.hpp"
#include "native_session_enrollment_runtime.hpp"
#include "native_route_inputs.hpp"
#include "native_credential_issuer.hpp"
#include "native_remote_runtime.hpp"
#include <aegis/common/version.hpp>
#include <aegis/control/service_identity.hpp>
#include <aegis/persistence/managed_sqlite_connection.hpp>

#include <csignal>
#include <cstdlib>
#include <iostream>
#include <string>
#include <utility>
#include <charconv>
#include <limits>

#include <unistd.h>

namespace {

volatile std::sig_atomic_t running = 1;

void handle_signal(int)
{
    running = 0;
}

} // namespace

int main()
{
    aegis::control::ControllerCircuitLifecycle circuit_lifecycle{};
    const char* policy_path = std::getenv("AEGIS_POLICY_SOCKET");
    const aegis::control::ControllerPolicyClient policy_client{
        policy_path != nullptr ? policy_path : ""
    };
    (void)policy_client;

    (void)circuit_lifecycle;

    using aegis::control::ServiceRole;
    using aegis::control::find_service;

    using aegis::persistence::ManagedSqliteConnection;
    using aegis::persistence::SqliteInitializationResult;
    using aegis::persistence::SqliteOpenPolicy;
    using aegis::persistence::SqliteStoragePolicy;

    constexpr auto role = ServiceRole::controller;

    const auto* identity = find_service(role);

    if (identity == nullptr) {
        std::cerr << "Controller identity unavailable\n";
        return EXIT_FAILURE;
    }

    const char* configured_path =
        std::getenv("AEGIS_CONTROL_DATABASE");

    if (configured_path == nullptr ||
        configured_path[0] == '\0') {
        std::cerr
            << "AEGIS_CONTROL_DATABASE must be configured\n";
        return EXIT_FAILURE;
    }

    const std::string database_path(configured_path);

    // V1 remains the temporary compatibility default.
    // V2 and V3 require explicit selection.
    // Selection never performs an automatic migration.
    int schema_version = 1;

    const char* configured_schema =
        std::getenv("AEGIS_CONTROL_SCHEMA_VERSION");

    if (configured_schema != nullptr) {
        const std::string requested(configured_schema);

        if (requested == "1") {
            schema_version = 1;
        } else if (requested == "2") {
            schema_version = 2;
        } else if (requested == "3") {
            schema_version = 3;
        } else {
            std::cerr
                << "AEGIS_CONTROL_SCHEMA_VERSION must be 1, 2, or 3\n";
            return EXIT_FAILURE;
        }
    }

    SqliteStoragePolicy storage{
        .database_owner = ::geteuid(),
        .trusted_administrator = std::nullopt,
        .approved_administrative_paths = {}
    };

    ManagedSqliteConnection database;

    const auto result = database.initialize(
        database_path,
        SqliteOpenPolicy::existing_only,
        storage,
        schema_version
    );

    if (result != SqliteInitializationResult::success) {
        std::cerr
            << "Controller database initialization failed: "
            << static_cast<int>(result)
            << '\n';

        return EXIT_FAILURE;
    }

    std::signal(SIGTERM, handle_signal);
    std::signal(SIGINT, handle_signal);

    aegis::control::NativeControllerSessions native_sessions;
    std::unique_ptr<aegis::controller::NativeCredentialListener> credential_listener;
    std::unique_ptr<aegis::controller::NativeSessionEnrollmentRuntime> enrollment_runtime;
    std::unique_ptr<aegis::controller::NativeCredentialListener> enrollment_listener;
    std::unique_ptr<aegis::controller::NativeRouteInputs> route_inputs;
    std::unique_ptr<aegis::controller::NativeCredentialListener> route_input_listener;
    const char* credential_socket = std::getenv("AEGIS_NATIVE_CREDENTIAL_SOCKET");
    const char* credential_gid = std::getenv("AEGIS_NATIVE_CREDENTIAL_GID");
    std::optional<gid_t> client_group;
    if (credential_gid != nullptr) {
        const std::string_view text{credential_gid};
        std::uint64_t value{};
        const auto parsed = std::from_chars(text.data(), text.data() + text.size(), value);
        if (credential_socket == nullptr || text.empty() || parsed.ec != std::errc{} ||
            parsed.ptr != text.data() + text.size() || value == 0 ||
            value >= std::numeric_limits<gid_t>::max()) {
            std::cerr << "Invalid native credential client group configuration\n";
            return EXIT_FAILURE;
        }
        client_group = static_cast<gid_t>(value);
    }
    if (credential_socket != nullptr) {
        if (::geteuid() != 10001 || credential_socket[0] != '/') {
            std::cerr << "Native credential listener requires service UID 10001 and an absolute socket path\n";
            return EXIT_FAILURE;
        }
        credential_listener = std::make_unique<aegis::controller::NativeCredentialListener>(native_sessions);
        if (!credential_listener->initialize(credential_socket, client_group)) {
            std::cerr << "Native credential listener initialization failed\n";
            return EXIT_FAILURE;
        }
        std::cout << "Native credential listener: bound; requires authorized enrolled session\n";
    }

    const char* enrollment_socket = std::getenv("AEGIS_NATIVE_ENROLLMENT_SOCKET");
    const char* client_config = std::getenv("AEGIS_NATIVE_CLIENT_CONFIG");
    if (enrollment_socket != nullptr || client_config != nullptr) {
        if (!credential_listener || !enrollment_socket || !client_config || client_config[0] != '/') {
            std::cerr << "Native enrollment requires credential listener, enrollment socket and root-owned client config\n";
            return EXIT_FAILURE;
        }
        enrollment_runtime = std::make_unique<aegis::controller::NativeSessionEnrollmentRuntime>(
            circuit_lifecycle, client_config);
        if (!enrollment_runtime->initialize()) {
            std::cerr << "Native client identity pin initialization failed\n";
            return EXIT_FAILURE;
        }
        enrollment_listener = std::make_unique<aegis::controller::NativeCredentialListener>(
            [&enrollment_runtime](int fd) { return enrollment_runtime->serve(fd); });
        if (!enrollment_listener->initialize(enrollment_socket, client_group)) {
            std::cerr << "Native session enrollment listener initialization failed\n";
            return EXIT_FAILURE;
        }
        std::cout << "Native session enrollment: enabled; allocation and issuance require explicit configuration\n";
    }

    const char* route_socket = std::getenv("AEGIS_NATIVE_ROUTE_INPUT_SOCKET");
    const char* inventory_db = std::getenv("AEGIS_NATIVE_INVENTORY_DATABASE");
    const char* directory_pin = std::getenv("AEGIS_NATIVE_DIRECTORY_PIN");
    const char* health_db = std::getenv("AEGIS_NATIVE_HEALTH_DATABASE");
    const char* health_policy = std::getenv("AEGIS_NATIVE_HEALTH_STORAGE_POLICY");
    if (route_socket || inventory_db || directory_pin || health_db || health_policy) {
        if (::geteuid() != 10001 || !route_socket || !inventory_db || !directory_pin || !health_db || !health_policy) {
            std::cerr << "Native route inputs require UID 10001 and all five explicit input/storage settings\n";
            return EXIT_FAILURE;
        }
        route_inputs = std::make_unique<aegis::controller::NativeRouteInputs>();
        if (!route_inputs->initialize({inventory_db, directory_pin, health_db, health_policy}, database_path)) {
            std::cerr << "Native authenticated route-input storage initialization failed\n";
            return EXIT_FAILURE;
        }
        route_input_listener = std::make_unique<aegis::controller::NativeCredentialListener>(
            [&route_inputs](int fd) { return route_inputs->serve(fd); });
        if (!route_input_listener->initialize(route_socket)) {
            std::cerr << "Native private route-input listener initialization failed\n";
            return EXIT_FAILURE;
        }
    }

    const char* remote_setting=std::getenv("AEGIS_NATIVE_REMOTE_CONTROL");
    if(remote_setting && std::string_view{remote_setting}!="1"){
        std::cerr<<"AEGIS_NATIVE_REMOTE_CONTROL must be explicit 1 when configured\n";return EXIT_FAILURE;
    }
    const bool remote_requested=remote_setting!=nullptr;
    const char* reserve_setting = std::getenv("AEGIS_NATIVE_REMOTE_RESERVE");
    if (reserve_setting && (!remote_requested || std::string_view{reserve_setting} != "1")) {
        std::cerr << "AEGIS_NATIVE_REMOTE_RESERVE requires native remote control and explicit 1\n";
        return EXIT_FAILURE;
    }
    const char* session_allocation = std::getenv("AEGIS_NATIVE_SESSION_ALLOCATION");
    std::unique_ptr<aegis::controller::NativeCredentialIssuer> credential_issuer;
    const char* issuer_configuration=std::getenv("AEGIS_NATIVE_ISSUER_CONFIG");
    const char* trust_authority_pin=std::getenv("AEGIS_NATIVE_TRUST_AUTHORITY_PIN");
    const char* trust_snapshots=std::getenv("AEGIS_NATIVE_TRUST_DIRECTORY");
    const char* trust_replay=std::getenv("AEGIS_NATIVE_TRUST_REPLAY_DATABASE");
    if(issuer_configuration || trust_authority_pin || trust_snapshots || trust_replay) {
        if(!issuer_configuration || !trust_authority_pin || !trust_snapshots || !trust_replay ||
            !session_allocation || std::string_view{session_allocation}!="1" || (!enrollment_runtime && !remote_requested) || !route_inputs) {
            std::cerr<<"Native credential issuer requires allocation and all four explicit Trust/key settings\n";
            return EXIT_FAILURE;
        }
        credential_issuer=std::make_unique<aegis::controller::NativeCredentialIssuer>(
            circuit_lifecycle,*route_inputs,policy_client,native_sessions,[&](const auto& owner){
                if(owner.authorized_uid==static_cast<uid_t>(-1))return remote_requested && aegis::controller::remote_owner_current(owner);
                return enrollment_runtime && enrollment_runtime->owner_current(owner);
            });
        if(!credential_issuer->initialize(issuer_configuration,trust_authority_pin,trust_snapshots,trust_replay)) {
            std::cerr<<"Native credential issuer key/Trust replay initialization failed\n";
            return EXIT_FAILURE;
        }
        std::cout<<"Native credential issuer: explicitly enabled; requires current signed relay Trust\n";
    }
    if (session_allocation != nullptr) {
        if (std::string_view{session_allocation} != "1" || (!enrollment_runtime && !remote_requested) || !route_inputs ||
            policy_path == nullptr || policy_path[0] != '/') {
            std::cerr << "Native session allocation requires explicit enrollment, route inputs and Policy socket\n";
            return EXIT_FAILURE;
        }
        if(enrollment_runtime)enrollment_runtime->set_allocator([&](const auto& pending)
                -> std::optional<aegis::control::ControllerCircuitLifecycle::NativeAllocation> {
            using namespace aegis::control;
            if (!enrollment_runtime->current() || !route_inputs->current() ||
                pending.receipt.expires_at <= native_credential_time()) return std::nullopt;
            const auto direction = pending.receipt.direction == ExtensionGrantDirection::outbound
                ? CircuitDirection::forward : CircuitDirection::return_path;
            auto allocation = circuit_lifecycle.native_allocation(pending.receipt.session_id, direction);
            if (!allocation) {
                std::uint64_t id{};
                if (RAND_bytes(reinterpret_cast<unsigned char*>(&id), sizeof(id)) != 1 || id == 0 ||
                    !circuit_lifecycle.allocate_native_initial(pending.receipt.session_id, direction, id,
                        route_inputs->evaluation(), policy_client, pending.receipt.hop_count)) return std::nullopt;
                allocation = circuit_lifecycle.native_allocation(pending.receipt.session_id, direction);
            }
            if (!allocation || allocation->hop_circuit_ids.size() != pending.receipt.hop_count ||
                allocation->selection.inventory_generation != route_inputs->evaluation().inventory_generation() ||
                !policy_client.approve(allocation->selection.route.relay_ids) ||
                !enrollment_runtime->current() || !route_inputs->current() ||
                !route_inputs->evaluation().evaluate(allocation->selection.route,
                    std::chrono::steady_clock::now(), std::chrono::seconds(30)).approved() ||
                pending.receipt.expires_at <= native_credential_time()) return std::nullopt;
            if(credential_issuer && !credential_issuer->enroll(pending.owner,pending.receipt.expires_at))
                std::cout<<"Native allocation retained; credential authorization unavailable\n";
            return allocation;
        });
        std::cout << "Native session route allocation: enabled\n";
    }
    std::unique_ptr<aegis::controller::NativeRemoteRuntime> remote_runtime;
    if(remote_requested){
        if(!credential_issuer || !route_inputs){std::cerr<<"Remote control requires initialized issuer and route inputs\n";return EXIT_FAILURE;}
        remote_runtime=std::make_unique<aegis::controller::NativeRemoteRuntime>(
            circuit_lifecycle,*route_inputs,policy_client,*credential_issuer,reserve_setting != nullptr);
        if(!remote_runtime->initialize()){std::cerr<<"Remote control lab listener initialization failed\n";return EXIT_FAILURE;}
        std::cout<<"Native encrypted remote control: enabled on lab port 17203; no VPN data plane activation\n";
    }

    std::cout
        << aegis::common::project_name
        << " "
        << aegis::common::project_version
        << '\n'
        << "Service: " << identity->name << '\n'
        << "Management IPv4: "
        << identity->ipv4_address << '\n'
        << "Management IPv6: "
        << identity->ipv6_address << '\n'
        << "Database: validated\n"
        << "Database schema: V" << schema_version << '\n'
        << "Status: running\n"
        << std::flush;

    const char* configured_trust_socket =
        std::getenv("AEGIS_TRUST_SOCKET");

    const std::string trust_socket =
        configured_trust_socket != nullptr
            ? configured_trust_socket
            : "";

    if (trust_socket.empty()) {
        std::cerr
            << "Trust monitoring: unconfigured "
            << "(AEGIS_TRUST_SOCKET)\n";
    }

    std::string previous_trust_status;

    while (running != 0) {
        const auto status = trust_socket.empty()
            ? aegis::controller::TrustStatus::unavailable
            : aegis::controller::query_trust_status(trust_socket);

        const std::string current_status =
            trust_socket.empty()
                ? "unconfigured"
                : aegis::controller::trust_status_name(status);

        if (current_status != previous_trust_status) {
            std::cout
                << "Trust status: " << current_status << '\n'
                << std::flush;

            previous_trust_status = current_status;
        }


        for (const auto& service : {
            std::pair{"Directory", "AEGIS_DIRECTORY_SOCKET"},
            std::pair{"Policy", "AEGIS_POLICY_SOCKET"}
        }) {
            const char* configured = std::getenv(service.second);
            const std::string path =
                configured != nullptr ? configured : "";

            const auto result = path.empty()
                ? aegis::controller::TrustStatus::unavailable
                : aegis::controller::query_service_status(path);

            const std::string state = path.empty()
                ? "unconfigured"
                : aegis::controller::trust_status_name(result);

            static std::string directory_previous;
            static std::string policy_previous;

            std::string& previous =
                service.first == std::string("Directory")
                    ? directory_previous
                    : policy_previous;

            if (state != previous) {
                std::cout << service.first
                          << " status: " << state << '\n'
                          << std::flush;
                previous = state;
            }
        }

        for (int second = 0; second < 10 && running != 0;
             ++second) {
            if(remote_runtime && !remote_runtime->poll_once()){std::cerr<<"Remote control event-loop failure\n";return EXIT_FAILURE;}
            if (route_input_listener && !route_input_listener->poll_once(100)) {
                std::cerr << "Native route-input event-loop failure\n";
                return EXIT_FAILURE;
            }
            if (credential_listener) {
                if (!credential_listener->poll_once(enrollment_listener ? 100 : 1000) ||
                    (enrollment_listener && !enrollment_listener->poll_once(100))) {
                    std::cerr << "Native credential listener event-loop failure\n";
                    return EXIT_FAILURE;
                }
            } else if (!route_input_listener) {
                ::sleep(1);
            }
        }
    }

    database.close();

    std::cout << "Controller stopped\n";

    return EXIT_SUCCESS;
}
