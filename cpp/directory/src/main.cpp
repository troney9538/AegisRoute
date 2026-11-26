#include <aegis/common/version.hpp>
#include <aegis/control/service_status_socket.hpp>
#include <aegis/control/service_identity.hpp>

#include <csignal>
#include <cstdlib>
#include <iostream>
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

    constexpr auto role = ServiceRole::directory;

    const auto* identity = find_service(role);

    if (identity == nullptr) {
        std::cerr
            << "Directory identity unavailable\n";

        return EXIT_FAILURE;
    }

    std::cout
        << aegis::common::project_name
        << " "
        << aegis::common::project_version
        << '\n'
        << "Service: "
        << identity->name
        << '\n'
        << "Management IPv4: "
        << identity->ipv4_address
        << '\n'
        << "Management IPv6: "
        << identity->ipv6_address
        << '\n'
        << "Status: running\n";

    std::signal(SIGTERM, handle_signal);
    std::signal(SIGINT, handle_signal);

    const char* socket_path = std::getenv("AEGIS_DIRECTORY_SOCKET");
    if (socket_path == nullptr || socket_path[0] == '\0') {
        std::cerr << "AEGIS_DIRECTORY_SOCKET required\n";
        return EXIT_FAILURE;
    }

    if (!aegis::control::serve_status_socket(socket_path, running))
        return EXIT_FAILURE;

    std::cout << "Service stopped\n";

    return EXIT_SUCCESS;
}
