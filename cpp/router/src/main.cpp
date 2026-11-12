#include <aegis/common/version.hpp>
#include <aegis/protocol/cell_serialization.hpp>
#include <aegis/protocol/constants.hpp>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

namespace
{

struct RouterConfig
{
    int listen_port{7000};
    std::string bind_address{"0.0.0.0"};
    std::string router_id{"UNSET"};
    std::string next_hop_address{};
    int next_hop_port{0};

    [[nodiscard]]
    bool has_next_hop() const noexcept
    {
        return !next_hop_address.empty() &&
               next_hop_port > 0;
    }
};

void print_usage(const char* program)
{
    std::cerr
        << "Usage: "
        << program
        << " <listen-port>"
        << " --router-id <id>"
        << " --next-hop <address:port>"
        << " [--bind-address <IPv4-address>]\n";
}

bool parse_port(
    std::string_view text,
    int& port)
{
    try {
        const int value = std::stoi(std::string{text});

        if (value < 1 || value > 65535) {
            return false;
        }

        port = value;
        return true;
    }
    catch (...) {
        return false;
    }
}

bool parse_endpoint(
    std::string_view text,
    std::string& address,
    int& port)
{
    const auto separator = text.rfind(':');

    if (separator == std::string_view::npos ||
        separator == 0 ||
        separator + 1 >= text.size()) {
        return false;
    }

    std::string parsed_address{
        text.substr(0, separator)
    };

    int parsed_port{0};

    if (!parse_port(
            text.substr(separator + 1),
            parsed_port)) {
        return false;
    }

    address = std::move(parsed_address);
    port = parsed_port;

    return true;
}

bool parse_arguments(
    int argc,
    char* argv[],
    RouterConfig& config)
{
    if (argc != 6 && argc != 8) {
        return false;
    }

    if (!parse_port(argv[1], config.listen_port)) {
        return false;
    }

    if (std::string_view{argv[2]} != "--router-id") {
        return false;
    }

    config.router_id = argv[3];

    if (config.router_id.empty()) {
        return false;
    }

    if (std::string_view{argv[4]} != "--next-hop") {
        return false;
    }

    if (!parse_endpoint(
            argv[5],
            config.next_hop_address,
            config.next_hop_port)) {
        return false;
    }

    if (argc == 8) {
        if (std::string_view{argv[6]} != "--bind-address") {
            return false;
        }
        in_addr parsed_address{};
        if (::inet_pton(AF_INET, argv[7], &parsed_address) != 1) {
            return false;
        }
        config.bind_address = argv[7];
    }
    return true;
}

bool send_all(
    int socket_fd,
    const std::uint8_t* data,
    std::size_t size)
{
    std::size_t sent{0};

    while (sent < size) {
        const auto result = ::send(
            socket_fd,
            data + sent,
            size - sent,
            0);

        if (result < 0) {
            if (errno == EINTR) {
                continue;
            }

            return false;
        }

        if (result == 0) {
            return false;
        }

        sent += static_cast<std::size_t>(result);
    }

    return true;
}

bool receive_exact(
    int socket_fd,
    std::uint8_t* data,
    std::size_t size)
{
    std::size_t received{0};

    while (received < size) {
        const auto result = ::recv(
            socket_fd,
            data + received,
            size - received,
            0);

        if (result < 0) {
            if (errno == EINTR) {
                continue;
            }

            return false;
        }

        if (result == 0) {
            return false;
        }

        received += static_cast<std::size_t>(result);
    }

    return true;
}

bool forward_wire_cell(
    const RouterConfig& config,
    int upstream_fd,
    const aegis::protocol::Cell& incoming_cell,
    const std::vector<std::uint8_t>& wire)
{
    const int socket_fd = ::socket(
        AF_INET,
        SOCK_STREAM,
        0);

    if (socket_fd < 0) {
        std::cerr
            << "Router "
            << config.router_id
            << ": failed to create next-hop socket\n";

        return false;
    }

    sockaddr_in destination{};
    destination.sin_family = AF_INET;
    destination.sin_port =
        htons(static_cast<std::uint16_t>(
            config.next_hop_port));

    if (::inet_pton(
            AF_INET,
            config.next_hop_address.c_str(),
            &destination.sin_addr) != 1) {
        std::cerr
            << "Router "
            << config.router_id
            << ": invalid next-hop IPv4 address\n";

        ::close(socket_fd);
        return false;
    }

    if (::connect(
            socket_fd,
            reinterpret_cast<sockaddr*>(&destination),
            sizeof(destination)) < 0) {
        std::cerr
            << "Router "
            << config.router_id
            << ": connection to next hop failed: "
            << std::strerror(errno)
            << '\n';

        ::close(socket_fd);
        return false;
    }

    const bool success = send_all(
        socket_fd,
        wire.data(),
        wire.size());

    if (!success) {
        std::cerr
            << "Router "
            << config.router_id
            << ": failed to forward complete cell\n";

        ::close(socket_fd);
        return false;
    }

    std::cout
        << "Router "
        << config.router_id
        << ": opaque cell forwarded unchanged to "
        << config.next_hop_address
        << ':'
        << config.next_hop_port
        << '\n';

    if (incoming_cell.header.message_type !=
        aegis::protocol::MessageType::circuit_create) {

        ::close(socket_fd);
        return true;
    }

    constexpr std::size_t response_header_size{28};

    std::array<std::uint8_t, response_header_size>
        response_header{};

    if (!receive_exact(
            socket_fd,
            response_header.data(),
            response_header.size())) {

        std::cerr
            << "Router "
            << config.router_id
            << ": failed to receive response header "
            << "from next hop\n";

        ::close(socket_fd);
        return false;
    }

    const std::uint32_t response_payload_length =
        (static_cast<std::uint32_t>(
            response_header[24]) << 24) |
        (static_cast<std::uint32_t>(
            response_header[25]) << 16) |
        (static_cast<std::uint32_t>(
            response_header[26]) << 8) |
        static_cast<std::uint32_t>(
            response_header[27]);

    if (response_payload_length >
        aegis::protocol::max_payload_size) {

        std::cerr
            << "Router "
            << config.router_id
            << ": response payload exceeds "
            << "protocol limit\n";

        ::close(socket_fd);
        return false;
    }

    std::vector<std::uint8_t> response_wire(
        response_header_size +
        static_cast<std::size_t>(
            response_payload_length));

    std::memcpy(
        response_wire.data(),
        response_header.data(),
        response_header.size());

    if (response_payload_length > 0 &&
        !receive_exact(
            socket_fd,
            response_wire.data() +
                response_header_size,
            response_payload_length)) {

        std::cerr
            << "Router "
            << config.router_id
            << ": incomplete response payload\n";

        ::close(socket_fd);
        return false;
    }

    ::close(socket_fd);

    aegis::protocol::Cell response_cell{};

    const aegis::protocol::CellParseResult
        response_parse =
            aegis::protocol::deserialize_cell(
                response_wire,
                response_cell);

    if (!response_parse.success() ||
        response_parse.bytes_consumed !=
            response_wire.size()) {

        std::cerr
            << "Router "
            << config.router_id
            << ": invalid response cell rejected\n";

        return false;
    }

    if (response_cell.header.message_type !=
            aegis::protocol::MessageType::circuit_created ||
        response_cell.header.circuit_id !=
            incoming_cell.header.circuit_id ||
        response_cell.header.sequence_number !=
            incoming_cell.header.sequence_number) {

        std::cerr
            << "Router "
            << config.router_id
            << ": unexpected circuit response rejected\n";

        return false;
    }

    if (!send_all(
            upstream_fd,
            response_wire.data(),
            response_wire.size())) {

        std::cerr
            << "Router "
            << config.router_id
            << ": failed to return response upstream\n";

        return false;
    }

    std::cout
        << "Router "
        << config.router_id
        << ": CIRCUIT_CREATED returned upstream "
        << "unchanged\n";

    return true;
}

bool process_connection(
    int connection_fd,
    const RouterConfig& config)
{
    constexpr std::size_t header_size{28};

    std::array<std::uint8_t, header_size> header{};

    if (!receive_exact(
            connection_fd,
            header.data(),
            header.size())) {
        std::cerr
            << "Router "
            << config.router_id
            << ": incomplete AegisRoute header\n";

        return false;
    }

    const std::uint32_t payload_length =
        (static_cast<std::uint32_t>(header[24]) << 24) |
        (static_cast<std::uint32_t>(header[25]) << 16) |
        (static_cast<std::uint32_t>(header[26]) << 8) |
        static_cast<std::uint32_t>(header[27]);

    if (payload_length >
        aegis::protocol::max_payload_size) {
        std::cerr
            << "Router "
            << config.router_id
            << ": payload length exceeds protocol limit\n";

        return false;
    }

    std::vector<std::uint8_t> wire(
        header_size +
        static_cast<std::size_t>(payload_length));

    std::memcpy(
        wire.data(),
        header.data(),
        header.size());

    if (payload_length > 0 &&
        !receive_exact(
            connection_fd,
            wire.data() + header_size,
            payload_length)) {
        std::cerr
            << "Router "
            << config.router_id
            << ": incomplete AegisRoute payload\n";

        return false;
    }

    aegis::protocol::Cell cell{};

    const aegis::protocol::CellParseResult parse_result =
        aegis::protocol::deserialize_cell(
            wire,
            cell);

    if (!parse_result.success()) {
        std::cerr
            << "Router "
            << config.router_id
            << ": invalid AegisRoute cell rejected\n";

        return false;
    }

    if (parse_result.bytes_consumed != wire.size()) {
        std::cerr
            << "Router "
            << config.router_id
            << ": cell length mismatch rejected\n";

        return false;
    }

    std::cout
        << "Router "
        << config.router_id
        << ": validated opaque cell\n"
        << "Circuit ID: "
        << cell.header.circuit_id
        << '\n'
        << "Sequence: "
        << cell.header.sequence_number
        << '\n'
        << "Payload length: "
        << cell.payload.size()
        << '\n';

    return forward_wire_cell(
        config,
        connection_fd,
        cell,
        wire);
}

} // namespace

int main(int argc, char* argv[])
{
    /*
     * Router telemetry must be visible immediately when stdout is
     * connected to a container logging backend rather than a TTY.
     * unitbuf flushes std::cout after each output operation.
     */
    std::cout << std::unitbuf;
    RouterConfig config{};

    if (!parse_arguments(argc, argv, config)) {
        print_usage(argv[0]);
        return EXIT_FAILURE;
    }

    std::cout
        << aegis::common::project_name
        << " router "
        << aegis::common::project_version
        << '\n'
        << "Router ID: "
        << config.router_id
        << '\n'
        << "Listen port: "
        << config.listen_port
        << '\n'
        << "Next hop: "
        << config.next_hop_address
        << ':'
        << config.next_hop_port
        << '\n';

    const int listen_fd = ::socket(
        AF_INET,
        SOCK_STREAM,
        0);

    if (listen_fd < 0) {
        std::cerr
            << "Failed to create listening socket: "
            << std::strerror(errno)
            << '\n';

        return EXIT_FAILURE;
    }

    int reuse_address{1};

    if (::setsockopt(
            listen_fd,
            SOL_SOCKET,
            SO_REUSEADDR,
            &reuse_address,
            sizeof(reuse_address)) < 0) {
        std::cerr
            << "Failed to configure listening socket\n";

        ::close(listen_fd);
        return EXIT_FAILURE;
    }

    sockaddr_in address{};
    address.sin_family = AF_INET;
    if (::inet_pton(AF_INET,
                    config.bind_address.c_str(),
                    &address.sin_addr) != 1) {
        std::cerr << "Invalid bind address\n";
        ::close(listen_fd);
        return EXIT_FAILURE;
    }
    address.sin_port =
        htons(static_cast<std::uint16_t>(
            config.listen_port));

    if (::bind(
            listen_fd,
            reinterpret_cast<sockaddr*>(&address),
            sizeof(address)) < 0) {
        std::cerr
            << "Failed to bind listening socket: "
            << std::strerror(errno)
            << '\n';

        ::close(listen_fd);
        return EXIT_FAILURE;
    }

    if (::listen(listen_fd, 16) < 0) {
        std::cerr
            << "Failed to listen: "
            << std::strerror(errno)
            << '\n';

        ::close(listen_fd);
        return EXIT_FAILURE;
    }

    std::cout
        << "Router listening on "
        << config.bind_address
        << ":"
        << config.listen_port
        << '\n';

    while (true) {
        sockaddr_in peer{};
        socklen_t peer_length{sizeof(peer)};

        const int connection_fd = ::accept(
            listen_fd,
            reinterpret_cast<sockaddr*>(&peer),
            &peer_length);

        if (connection_fd < 0) {
            if (errno == EINTR) {
                continue;
            }

            std::cerr
                << "Router accept failed: "
                << std::strerror(errno)
                << '\n';

            continue;
        }

        char peer_address[INET_ADDRSTRLEN]{};

        if (::inet_ntop(
                AF_INET,
                &peer.sin_addr,
                peer_address,
                sizeof(peer_address)) != nullptr) {
            std::cout
                << "Router "
                << config.router_id
                << ": connection accepted from "
                << peer_address
                << ':'
                << ntohs(peer.sin_port)
                << '\n';
        }

        if (!process_connection(
                connection_fd,
                config)) {
            std::cerr
                << "Router "
                << config.router_id
                << ": connection processing failed\n";
        }

        ::close(connection_fd);
    }

    ::close(listen_fd);
    return EXIT_SUCCESS;
}
