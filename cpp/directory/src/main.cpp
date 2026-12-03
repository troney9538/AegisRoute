#include <aegis/control/relay_inventory_frame_v1.hpp>

#include <cerrno>
#include <cstring>
#include <fstream>
#include <span>
#include <string_view>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <vector>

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

int publish_inventory(std::string_view socket_path, const char* frame_path)
{
    using namespace aegis::control;

    const auto fail = [](const char* message) {
        std::cerr << message << '\n';
        return EXIT_FAILURE;
    };

    sockaddr_un address{};
    if (socket_path.empty() || socket_path.front() != '/' ||
        socket_path.size() >= sizeof(address.sun_path)) {
        return fail("Expected an absolute Policy socket path");
    }

    // Wire frame: four-byte length, Ed25519 signature, ML-DSA-65 signature, payload.
    constexpr std::size_t overhead = 4 + 64 + 3309;
    constexpr std::size_t maximum_frame = overhead + max_relay_inventory_bytes_v1;
    std::ifstream input(frame_path, std::ios::binary);
    if (!input)
        return fail("Could not open signed inventory frame");

    std::vector<std::uint8_t> frame(maximum_frame + 1);
    input.read(reinterpret_cast<char*>(frame.data()), frame.size());
    if (input.bad() || !input.eof() ||
        input.gcount() < static_cast<std::streamsize>(overhead)) {
        return fail("Invalid signed inventory frame size");
    }
    frame.resize(static_cast<std::size_t>(input.gcount()));

    std::uint32_t payload_length{};
    if (!decode_relay_inventory_length_v1(std::span{frame}.first<4>(), payload_length) ||
        frame.size() - overhead != payload_length) {
        return fail("Invalid signed inventory frame length");
    }

    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return fail("Could not create Policy socket connection");
    struct CloseSocket {
        int fd;
        ~CloseSocket() { ::close(fd); }
    } guard{fd};

    const timeval timeout{3, 0};
    if (::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) != 0 ||
        ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0) {
        return fail("Could not configure Policy socket timeouts");
    }

    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path, socket_path.data(), socket_path.size());
    if (::connect(fd, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0)
        return fail("Could not connect to Policy");

    const auto send_all = [fd](std::span<const std::uint8_t> bytes) {
        while (!bytes.empty()) {
            const auto sent = ::send(fd, bytes.data(), bytes.size(), MSG_NOSIGNAL);
            if (sent < 0 && errno == EINTR)
                continue;
            if (sent <= 0)
                return false;
            bytes = bytes.subspan(static_cast<std::size_t>(sent));
        }
        return true;
    };

    constexpr std::array<std::uint8_t, 8> request{'A', 'G', 'I', '1', 1, 1, 0, 0};
    if (!send_all(request) || !send_all(frame) || ::shutdown(fd, SHUT_WR) != 0)
        return fail("Could not send signed inventory frame");

    std::uint8_t reply{};
    ssize_t received{};
    do {
        received = ::recv(fd, &reply, 1, 0);
    } while (received < 0 && errno == EINTR);
    if (received != 1)
        return fail("Policy did not acknowledge the inventory frame");

    switch (reply) {
    case 0:
        std::cout << "Policy applied signed inventory\n";
        return EXIT_SUCCESS;
    case 1:
        return fail("Policy rejected signed inventory");
    case 2:
        return fail("Policy rejected stale inventory generation");
    case 3:
        return fail("Policy could not persist signed inventory");
    default:
        return fail("Invalid Policy inventory reply");
    }
}

} // namespace

int main(int argc, char* argv[])
{
    if (argc == 4 && std::string_view{argv[1]} == "--publish-inventory")
        return publish_inventory(argv[2], argv[3]);
    if (argc != 1) {
        std::cerr << "Usage: aegis-directory [--publish-inventory SOCKET FRAME]\n";
        return EXIT_FAILURE;
    }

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
