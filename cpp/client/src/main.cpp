#include <aegis/common/version.hpp>
#include <aegis/protocol/cell.hpp>
#include <aegis/protocol/cell_serialization.hpp>
#include <aegis/protocol/message_type.hpp>

#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

namespace {

constexpr std::string_view default_server_address{"127.0.0.1"};
constexpr int default_server_port{7000};

bool send_all(
    const int socket_fd,
    const std::uint8_t* data,
    const std::size_t size)
{
    std::size_t total_sent{0};

    while (total_sent < size) {
        const ssize_t sent =
            ::send(
                socket_fd,
                data + total_sent,
                size - total_sent,
                0
            );

        if (sent < 0) {
            if (errno == EINTR) {
                continue;
            }

            return false;
        }

        if (sent == 0) {
            return false;
        }

        total_sent +=
            static_cast<std::size_t>(sent);
    }

    return true;
}

} // namespace

int main(int argc, char* argv[])
{
    using namespace aegis::protocol;

    const std::string_view server_address =
        argc >= 2
            ? std::string_view{argv[1]}
            : default_server_address;

    int server_port = default_server_port;

    if (argc >= 3) {
        try {
            server_port = std::stoi(argv[2]);

            if (server_port < 1 || server_port > 65535) {
                throw std::out_of_range{"port"};
            }
        }
        catch (const std::exception&) {
            std::cerr
                << "Invalid port: "
                << argv[2]
                << '\n';

            return EXIT_FAILURE;
        }
    }

    constexpr std::string_view test_message{
        "AEGISROUTE TEST MESSAGE 001"
    };

    Cell cell{};

    cell.header.message_type =
        MessageType::relay_data;

    cell.header.circuit_id = 42;
    cell.header.sequence_number = 1;

    cell.payload.assign(
        test_message.begin(),
        test_message.end()
    );

    const CellSerializeResult result =
        serialize_cell(cell);

    if (!result.success()) {
        std::cerr
            << "Cell serialization failed\n";

        return EXIT_FAILURE;
    }

    std::cout
        << aegis::common::project_name
        << " client "
        << aegis::common::project_version
        << '\n';

    std::cout
        << "Connecting to "
        << server_address
        << ':'
        << server_port
        << '\n';

    const int socket_fd =
        ::socket(AF_INET, SOCK_STREAM, 0);

    if (socket_fd < 0) {
        std::cerr
            << "socket() failed: "
            << std::strerror(errno)
            << '\n';

        return EXIT_FAILURE;
    }

    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(server_port);

    if (::inet_pton(
            AF_INET,
            server_address.data(),
            &address.sin_addr) != 1) {

        std::cerr << "Invalid server address\n";
        ::close(socket_fd);
        return EXIT_FAILURE;
    }

    if (::connect(
            socket_fd,
            reinterpret_cast<sockaddr*>(&address),
            sizeof(address)) < 0) {

        std::cerr
            << "connect() failed: "
            << std::strerror(errno)
            << '\n';

        ::close(socket_fd);
        return EXIT_FAILURE;
    }

    std::cout
        << "Connected\n"
        << "Sending "
        << result.bytes.size()
        << "-byte AegisRoute cell\n";

    if (!send_all(
            socket_fd,
            result.bytes.data(),
            result.bytes.size())) {

        std::cerr
            << "Failed to send complete cell: "
            << std::strerror(errno)
            << '\n';

        ::close(socket_fd);
        return EXIT_FAILURE;
    }

    ::close(socket_fd);

    std::cout
        << "Cell sent successfully\n";

    return EXIT_SUCCESS;
}
