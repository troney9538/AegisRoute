#include <aegis/control/controller_circuit_lifecycle.hpp>
#include "trust_status_client.hpp"
#include <aegis/common/version.hpp>
#include <aegis/control/service_identity.hpp>
#include <aegis/persistence/managed_sqlite_connection.hpp>

#include <csignal>
#include <cstdlib>
#include <iostream>
#include <string>
#include <utility>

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
            ::sleep(1);
        }
    }

    database.close();

    std::cout << "Controller stopped\n";

    return EXIT_SUCCESS;
}
