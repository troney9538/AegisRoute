#include "../../relay/src/tcp_endpoint.hpp"
#include "../../relay/src/tcp_listener.hpp"

#include <aegis/common/version.hpp>
#include <aegis/control/controller_circuit_lifecycle.hpp>
#include <aegis/protocol/cell_serialization.hpp>
#include <aegis/protocol/constants.hpp>

#include <openssl/ssl.h>

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <charconv>
#include <optional>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <csignal>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace
{

using TlsContext = std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)>;
using TlsConnection = std::unique_ptr<SSL, decltype(&SSL_free)>;

bool configure_edge_tls(TlsContext& context)
{
    const auto* ca = std::getenv("AEGIS_EDGE_TLS_CA");
    const auto* cert = std::getenv("AEGIS_EDGE_TLS_CERT");
    const auto* key = std::getenv("AEGIS_EDGE_TLS_KEY");
    if (!ca && !cert && !key)
        return true;
    if (!ca || !cert || !key)
        return false;

    context.reset(SSL_CTX_new(TLS_server_method()));
    if (!context ||
        SSL_CTX_set_min_proto_version(context.get(), TLS1_3_VERSION) != 1 ||
        SSL_CTX_load_verify_locations(context.get(), ca, nullptr) != 1 ||
        SSL_CTX_use_certificate_chain_file(context.get(), cert) != 1 ||
        SSL_CTX_use_PrivateKey_file(context.get(), key, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(context.get()) != 1)
        return false;

    SSL_CTX_set_verify(context.get(), SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
                       nullptr);
    return true;
}

struct RouterConfig
{
    int listen_port{7000};
    std::string bind_address{"0.0.0.0"};
    std::string router_id{"UNSET"};
    std::string next_hop_address{};
    aegis::relay::TcpEndpoint next_hop{};
    bool listen_dual_stack{false};
    std::optional<aegis::control::ControllerPolicyClient> edge_policy{};
    std::vector<std::string> edge_route{};
    aegis::common::CircuitId edge_circuit_id{};

    [[nodiscard]]
    bool has_next_hop() const noexcept
    {
        return next_hop.length != 0;
    }
};

bool configure_edge_policy(RouterConfig& config, bool tls_enabled)
{
    const auto* socket = std::getenv("AEGIS_EDGE_POLICY_SOCKET");
    const auto* route = std::getenv("AEGIS_EDGE_POLICY_ROUTE");
    const auto* circuit = std::getenv("AEGIS_EDGE_POLICY_CIRCUIT_ID");
    if (!socket && !route && !circuit)
        return true;
    if (!tls_enabled || !socket || socket[0] != '/' || !route || !circuit)
        return false;

    const std::string_view circuit_text{circuit};
    const auto end = circuit_text.data() + circuit_text.size();
    const auto parsed = std::from_chars(circuit_text.data(), end, config.edge_circuit_id);
    if (parsed.ec != std::errc{} || parsed.ptr != end || config.edge_circuit_id == 0)
        return false;

    std::string_view remaining{route};
    for (;;) {
        const auto separator = remaining.find(',');
        config.edge_route.emplace_back(remaining.substr(0, separator));
        if (separator == std::string_view::npos)
            break;
        if (config.edge_route.size() == 4)
            return false;
        remaining.remove_prefix(separator + 1);
    }
    if (!aegis::control::valid_controller_route(config.edge_route))
        return false;

    config.edge_policy.emplace(socket);
    return true;
}

void print_usage(const char* program)
{
    std::cerr
        << "Usage: "
        << program
        << " <listen-port>"
        << " --router-id <id>"
        << " --next-hop <address:port>"
        << " [--bind-address <IPv4-address> | --listen-dual-stack]\n";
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

bool parse_arguments(
    int argc,
    char* argv[],
    RouterConfig& config)
{
    if (argc != 6 && argc != 7 && argc != 8) {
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

    if (!aegis::relay::parse_tcp_endpoint(argv[5], config.next_hop)) {
        return false;
    }
    config.next_hop_address = argv[5];

    if (argc == 7) {
        if (std::string_view{argv[6]} != "--listen-dual-stack") {
            return false;
        }
        config.listen_dual_stack = true;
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
    std::size_t size,
    SSL* tls = nullptr)
{
    std::size_t sent{0};

    while (sent < size) {
        if (tls) {
            std::size_t written{};
            if (SSL_write_ex(tls, data + sent, size - sent, &written) != 1 || !written)
                return false;
            sent += written;
            continue;
        }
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
    std::size_t size,
    SSL* tls = nullptr)
{
    std::size_t received{0};

    while (received < size) {
        if (tls) {
            std::size_t count{};
            if (SSL_read_ex(tls, data + received, size - received, &count) != 1 || !count)
                return false;
            received += count;
            continue;
        }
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
    const std::vector<std::uint8_t>& wire,
    SSL* upstream_tls)
{
    const int socket_fd = ::socket(
        config.next_hop.family,
        SOCK_STREAM,
        0);

    if (socket_fd < 0) {
        std::cerr
            << "Router "
            << config.router_id
            << ": failed to create next-hop socket\n";

        return false;
    }

    if (::connect(
            socket_fd,
            reinterpret_cast<const sockaddr*>(&config.next_hop.address),
            config.next_hop.length) < 0) {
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
        << '\n';

    using aegis::protocol::MessageType;
    MessageType expected_response{};
    switch (incoming_cell.header.message_type) {
    case MessageType::circuit_create:
        expected_response = MessageType::circuit_created;
        break;
    case MessageType::circuit_confirm:
        expected_response = MessageType::circuit_confirmed;
        break;
    case MessageType::circuit_extend:
        expected_response = MessageType::circuit_extended;
        break;
    default:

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

    if (response_cell.header.message_type != expected_response ||
        response_cell.header.protocol_version !=
            incoming_cell.header.protocol_version ||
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
            response_wire.size(),
            upstream_tls)) {

        std::cerr
            << "Router "
            << config.router_id
            << ": failed to return response upstream\n";

        return false;
    }

    std::cout
        << "Router "
        << config.router_id
        << ": circuit handshake response returned upstream "
        << "unchanged\n";

    return true;
}

bool process_connection(
    int connection_fd,
    const RouterConfig& config,
    SSL_CTX* tls_context)
{
    TlsConnection tls{nullptr, SSL_free};
    if (tls_context) {
        const timeval timeout{3, 0};
        if (::setsockopt(connection_fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0 ||
            ::setsockopt(connection_fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) != 0)
            return false;
        tls.reset(SSL_new(tls_context));
        if (!tls || SSL_set_fd(tls.get(), connection_fd) != 1 || SSL_accept(tls.get()) != 1) {
            std::cerr << "Edge TLS authentication failed\n";
            return false;
        }
        std::cout << "Edge TLS client authenticated\n";
    }

    constexpr std::size_t header_size{28};

    std::array<std::uint8_t, header_size> header{};

    if (!receive_exact(
            connection_fd,
            header.data(),
            header.size(),
            tls.get())) {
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
            payload_length,
            tls.get())) {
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

    if (config.edge_policy &&
        (cell.header.circuit_id != config.edge_circuit_id ||
         !config.edge_policy->approve(config.edge_route))) {
        std::cerr << "Edge forwarding denied by circuit or route policy\n";
        return false;
    }

    return forward_wire_cell(
        config,
        connection_fd,
        cell,
        wire,
        tls.get());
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
    TlsContext tls_context{nullptr, SSL_CTX_free};
    if (!configure_edge_tls(tls_context)) {
        std::cerr << "Invalid Edge TLS configuration\n";
        return EXIT_FAILURE;
    }
    if (tls_context)
        std::signal(SIGPIPE, SIG_IGN);

    if (!configure_edge_policy(config, static_cast<bool>(tls_context))) {
        std::cerr << "Invalid Edge policy configuration\n";
        return EXIT_FAILURE;
    }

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

    int listen_ipv6_fd = -1;
    if (config.listen_dual_stack) {
        listen_ipv6_fd = aegis::relay::create_tcp_listener(
            AF_INET6, static_cast<std::uint16_t>(config.listen_port));
        if (listen_ipv6_fd < 0) {
            ::close(listen_fd);
            return EXIT_FAILURE;
        }
        std::cout << "Router also listening on IPv6 port "
                  << config.listen_port << '\n';
    }

    std::array<pollfd, 2> listeners{{
        {listen_fd, POLLIN, 0},
        {listen_ipv6_fd, POLLIN, 0},
    }};
    std::size_t next_listener = 0;
    while (true) {
        if (::poll(listeners.data(), listeners.size(), -1) < 0) {
            if (errno == EINTR) {
                continue;
            }
            std::cerr << "Router poll failed: " << std::strerror(errno) << '\n';
            break;
        }

        int ready_fd = -1;
        for (std::size_t offset = 0; offset < listeners.size(); ++offset) {
            const auto index = (next_listener + offset) % listeners.size();
            if ((listeners[index].revents & POLLIN) != 0) {
                ready_fd = listeners[index].fd;
                next_listener = (index + 1) % listeners.size();
                break;
            }
        }
        if (ready_fd < 0) {
            std::cerr << "Router listener stopped responding\n";
            break;
        }

        sockaddr_storage peer{};
        socklen_t peer_length{sizeof(peer)};

        const int connection_fd = ::accept(
            ready_fd,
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

        char peer_address[NI_MAXHOST]{};
        char peer_port[NI_MAXSERV]{};
        if (::getnameinfo(reinterpret_cast<const sockaddr*>(&peer), peer_length,
                          peer_address, sizeof(peer_address), peer_port,
                          sizeof(peer_port), NI_NUMERICHOST | NI_NUMERICSERV) == 0) {
            std::cout << "Router " << config.router_id
                      << ": connection accepted from [" << peer_address
                      << "]:" << peer_port << '\n';
        }

        if (!process_connection(
                connection_fd,
                config,
                tls_context.get())) {
            std::cerr
                << "Router "
                << config.router_id
                << ": connection processing failed\n";
        }

        ::close(connection_fd);
    }

    if (listen_ipv6_fd >= 0) {
        ::close(listen_ipv6_fd);
    }
    ::close(listen_fd);
    return EXIT_FAILURE;
}
