#include "native_publication.hpp"
#include <aegis/common/version.hpp>
#include <aegis/control/service_identity.hpp>
#include <aegis/trust/admin_status_dispatch_v1.hpp>
#include <aegis/trust/admin_status_response_v1.hpp>
#include <aegis/trust/runtime_status_authorization_v1.hpp>
#include <aegis/persistence/managed_sqlite_connection.hpp>
#include <aegis/persistence/sqlite_storage_policy_config.hpp>

#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <optional>
#include <string>

#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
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
    using aegis::control::ServiceRole;
    using aegis::control::find_service;

    const auto* identity =
        find_service(ServiceRole::trust);

    if (!identity) {
        std::cerr << "Trust identity unavailable\n";
        return EXIT_FAILURE;
    }

    const char* configured_socket =
        std::getenv("AEGIS_TRUST_SOCKET");

    if (!configured_socket ||
        configured_socket[0] != '/') {
        std::cerr
            << "AEGIS_TRUST_SOCKET requires an absolute path\n";
        return EXIT_FAILURE;
    }

    const char* configured_database =
        std::getenv("AEGIS_TRUST_DATABASE");

    if (!configured_database ||
        configured_database[0] != '/') {
        std::cerr
            << "AEGIS_TRUST_DATABASE requires an absolute path\n";
        return EXIT_FAILURE;
    }

    const char* configured_policy =
        std::getenv("AEGIS_TRUST_STORAGE_POLICY");

    if (!configured_policy ||
        configured_policy[0] != '/') {
        std::cerr
            << "AEGIS_TRUST_STORAGE_POLICY requires an absolute path\n";
        return EXIT_FAILURE;
    }

    aegis::persistence::SqliteStoragePolicy storage{};

    const auto policy_result =
        aegis::persistence::load_storage_policy_config(
            configured_policy,
            storage
        );

    if (policy_result !=
        aegis::persistence::StoragePolicyConfigResult::success) {
        std::cerr
            << "Trust storage policy validation failed: "
            << static_cast<int>(policy_result)
            << '\n';
        return EXIT_FAILURE;
    }

    aegis::persistence::ManagedSqliteConnection database;

    const auto initialization = database.initialize(
        configured_database,
        aegis::persistence::SqliteOpenPolicy::existing_only,
        storage,
        3
    );

    if (initialization !=
        aegis::persistence::SqliteInitializationResult::success) {
        std::cerr
            << "Trust V3 database validation failed: "
            << static_cast<int>(initialization)
            << '\n';
        return EXIT_FAILURE;
    }

    // Verified receiver-visible UID under the deployed
    // rootless Podman keep-id mapping.
    //
    // This policy authorizes read-only runtime status only.
    const aegis::trust::RuntimeStatusAuthorizationV1
        status_authorization{
            std::optional<uid_t>{10001}
        };

    aegis::trust::NativePublication publication;

    if (!publication.initialize()) {
        std::cerr
            << "Native Trust publication initialization failed\n";
        return EXIT_FAILURE;
    }

    if (publication.enabled()) {
        std::cout
            << "Native Trust publication initialized\n";
    }

    const std::string socket_path(configured_socket);

    if (socket_path.size() >= sizeof(sockaddr_un::sun_path)) {
        std::cerr << "Trust socket path too long\n";
        return EXIT_FAILURE;
    }

    const int listener =
        ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);

    if (listener < 0) {
        std::perror("socket");
        return EXIT_FAILURE;
    }

    sockaddr_un address{};
    address.sun_family = AF_UNIX;

    std::memcpy(
        address.sun_path,
        socket_path.c_str(),
        socket_path.size() + 1
    );

    // Never remove an existing filesystem entry.
    // An occupied path is a startup failure.
    struct stat existing{};

    if (::lstat(socket_path.c_str(), &existing) == 0 ||
        errno != ENOENT) {
        std::cerr << "Trust socket path already occupied\n";
        ::close(listener);
        return EXIT_FAILURE;
    }

    const mode_t previous_umask = ::umask(0077);

    const int bound = ::bind(
        listener,
        reinterpret_cast<const sockaddr*>(&address),
        sizeof(address)
    );

    ::umask(previous_umask);

    if (bound != 0) {
        std::perror("bind");
        ::close(listener);
        return EXIT_FAILURE;
    }

    struct stat bound_socket{};

    if (::lstat(socket_path.c_str(), &bound_socket) != 0 ||
        !S_ISSOCK(bound_socket.st_mode)) {
        std::cerr << "Cannot verify bound Trust socket\n";
        ::close(listener);
        return EXIT_FAILURE;
    }

    const auto remove_owned_socket = [&]() {
        struct stat current{};

        if (::lstat(socket_path.c_str(), &current) == 0 &&
            S_ISSOCK(current.st_mode) &&
            current.st_dev == bound_socket.st_dev &&
            current.st_ino == bound_socket.st_ino) {
            ::unlink(socket_path.c_str());
        }
    };

    if (::listen(listener, 8) != 0) {
        std::perror("listen");
        remove_owned_socket();
        ::close(listener);
        return EXIT_FAILURE;
    }

    struct sigaction action{};
    action.sa_handler = handle_signal;
    sigemptyset(&action.sa_mask);

    ::sigaction(SIGTERM, &action, nullptr);
    ::sigaction(SIGINT, &action, nullptr);

    std::cout
        << aegis::common::project_name << " "
        << aegis::common::project_version << '\n'
        << "Service: " << identity->name << '\n'
        << "Management IPv4: " << identity->ipv4_address << '\n'
        << "Management IPv6: " << identity->ipv6_address << '\n'
        << "Administration socket: " << socket_path << '\n'
        << "Database schema: V3 validated\n"
        << "Credential mutations: disabled\n"
        << "Status: running\n"
        << std::flush;

    bool publication_available = true;

    while (running) {
        if (publication.enabled()) {
            const bool refreshed = publication.refresh();

            if (refreshed != publication_available) {
                std::cout
                    << "Native Trust publication: "
                    << (refreshed ? "AVAILABLE" : "UNAVAILABLE")
                    << '\n' << std::flush;

                publication_available = refreshed;
            }

            pollfd ready{};
            ready.fd = listener;
            ready.events = POLLIN;

            const int result = ::poll(&ready, 1, 1000);

            if (result < 0) {
                if (errno == EINTR)
                    continue;

                std::perror("poll");
                break;
            }

            if (result == 0)
                continue;

            if (!(ready.revents & POLLIN))
                break;
        }

        const int client =
            ::accept4(listener, nullptr, nullptr, SOCK_CLOEXEC);

        if (client < 0) {
            if (errno == EINTR)
                continue;

            std::perror("accept4");
            break;
        }

        const auto outcome =
            aegis::trust::dispatch_admin_status_v1(
                client,
                status_authorization
            );

        switch (outcome.result) {
            case aegis::trust::AdminDispatchResultV1::status_accepted:
                // A status response requires the validated
                // database connection to remain available.
                if (database.get() != nullptr && running) {
                    const auto write_result =
                        aegis::trust::write_admin_response_v1(
                            client,
                            aegis::trust::AdminResponseCodeV1::status_ready
                        );

                    if (write_result !=
                        aegis::trust::AdminWriteResultV1::success) {
                        std::cerr
                            << "Trust status response write failed\n";
                    }
                }
                break;

            case aegis::trust::AdminDispatchResultV1::mutation_disabled: {
                const auto write_result =
                    aegis::trust::write_admin_response_v1(
                        client,
                        aegis::trust::AdminResponseCodeV1::mutation_disabled
                    );

                if (write_result !=
                    aegis::trust::AdminWriteResultV1::success) {
                    std::cerr
                        << "Trust mutation-disabled response write failed\n";
                }
                break;
            }

            case aegis::trust::AdminDispatchResultV1::authentication_failed:
            case aegis::trust::AdminDispatchResultV1::read_failed:
                // Fail closed without a response.
                break;
        }

        ::close(client);
    }

    ::close(listener);
    remove_owned_socket();
    database.close();

    std::cout << "Trust stopped\n";

    return EXIT_SUCCESS;
}
