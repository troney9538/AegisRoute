#include "circuit_state.hpp"
#include "tcp_connect.hpp"

#include <aegis/common/version.hpp>
#include <aegis/crypto/cell_crypto_context.hpp>
#include <aegis/crypto/hop_key.hpp>
#include <aegis/crypto/onion_layer.hpp>
#include <aegis/crypto/x25519.hpp>
#include <aegis/protocol/cell.hpp>
#include <aegis/protocol/cell_serialization.hpp>
#include <aegis/protocol/circuit_handshake.hpp>
#include <aegis/protocol/constants.hpp>
#include <aegis/protocol/serialization.hpp>
#include <aegis/protocol/validation.hpp>

#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <unistd.h>

namespace {

constexpr int default_port{7000};
constexpr std::string_view default_relay_id{"UNASSIGNED"};

struct RelayConfig
{
    int listen_port{default_port};
    std::string relay_id{default_relay_id};
    std::string next_hop_address{};
    int next_hop_port{0};

    [[nodiscard]] bool has_next_hop() const noexcept
    {
        return !next_hop_address.empty();
    }
};

[[nodiscard]] RelayConfig parse_config(
    const int argc,
    char* argv[])
{
    RelayConfig config{};

    if (argc >= 2) {
        try {
            config.listen_port = std::stoi(argv[1]);

            if (config.listen_port < 1 ||
                config.listen_port > 65535) {

                throw std::out_of_range{"port"};
            }
        }
        catch (const std::exception&) {
            std::cerr
                << "Invalid port: "
                << argv[1]
                << '\n';

            std::exit(EXIT_FAILURE);
        }
    }

    for (int index = 2; index < argc; ++index) {
        const std::string_view argument{argv[index]};

        if (argument == "--relay-id") {
            if (index + 1 >= argc) {
                std::cerr
                    << "--relay-id requires a value\n";

                std::exit(EXIT_FAILURE);
            }

            config.relay_id = argv[++index];

            if (config.relay_id.empty()) {
                std::cerr
                    << "Relay ID cannot be empty\n";

                std::exit(EXIT_FAILURE);
            }

            continue;
        }

        if (argument == "--next-hop") {
            if (index + 1 >= argc) {
                std::cerr
                    << "--next-hop requires ADDRESS:PORT\n";

                std::exit(EXIT_FAILURE);
            }

            const std::string value{argv[++index]};
            const std::size_t separator = value.rfind(':');

            if (separator == std::string::npos ||
                separator == 0 ||
                separator + 1 >= value.size()) {

                std::cerr
                    << "Invalid next hop: "
                    << value
                    << '\n';

                std::exit(EXIT_FAILURE);
            }

            config.next_hop_address =
                value.substr(0, separator);

            try {
                config.next_hop_port =
                    std::stoi(value.substr(separator + 1));

                if (config.next_hop_port < 1 ||
                    config.next_hop_port > 65535) {

                    throw std::out_of_range{"next-hop port"};
                }
            }
            catch (const std::exception&) {
                std::cerr
                    << "Invalid next-hop port: "
                    << value
                    << '\n';

                std::exit(EXIT_FAILURE);
            }

            continue;
        }

        std::cerr
            << "Unknown argument: "
            << argument
            << '\n';

        std::exit(EXIT_FAILURE);
    }

    return config;
}

bool configure_socket_timeouts(
    const int socket_fd,
    const long timeout_seconds = 5)
{
    const timeval timeout{
        timeout_seconds,
        0
    };

    return
        ::setsockopt(
            socket_fd,
            SOL_SOCKET,
            SO_RCVTIMEO,
            &timeout,
            sizeof(timeout)) == 0 &&
        ::setsockopt(
            socket_fd,
            SOL_SOCKET,
            SO_SNDTIMEO,
            &timeout,
            sizeof(timeout)) == 0;
}

bool receive_exact(
    const int socket_fd,
    std::uint8_t* buffer,
    const std::size_t size)
{
    std::size_t total_received{0};

    while (total_received < size) {
        const ssize_t received =
            ::recv(
                socket_fd,
                buffer + total_received,
                size - total_received,
                0
            );

        if (received < 0) {
            if (errno == EINTR) {
                continue;
            }

            return false;
        }

        if (received == 0) {
            return false;
        }

        total_received +=
            static_cast<std::size_t>(received);
    }

    return true;
}

bool send_all(
    const int socket_fd,
    const std::uint8_t* buffer,
    const std::size_t size)
{
    std::size_t total_sent{0};

    while (total_sent < size) {
        const ssize_t sent =
            ::send(
                socket_fd,
                buffer + total_sent,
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

bool forward_cell(
    const RelayConfig& config,
    const std::vector<std::uint8_t>& wire_cell)
{
    if (!config.has_next_hop()) {
        return true;
    }

    const int forward_fd =
        ::socket(AF_INET, SOCK_STREAM, 0);

    if (forward_fd < 0) {
        std::cerr
            << "Forwarding failed: socket(): "
            << std::strerror(errno)
            << '\n';

        return false;
    }

    if (!configure_socket_timeouts(forward_fd)) {
        std::cerr
            << "Forwarding failed: socket timeout configuration\n";

        ::close(forward_fd);
        return false;
    }

    sockaddr_in next_hop{};
    next_hop.sin_family = AF_INET;
    next_hop.sin_port =
        htons(
            static_cast<std::uint16_t>(
                config.next_hop_port
            )
        );

    const int conversion =
        ::inet_pton(
            AF_INET,
            config.next_hop_address.c_str(),
            &next_hop.sin_addr
        );

    if (conversion != 1) {
        std::cerr
            << "Forwarding failed: invalid IPv4 next hop "
            << config.next_hop_address
            << '\n';

        ::close(forward_fd);
        return false;
    }

    if (!aegis::relay::connect_with_timeout(
            forward_fd,
            next_hop,
            3000)) {

        std::cerr
            << "Forwarding failed: cannot connect to "
            << config.next_hop_address
            << ':'
            << config.next_hop_port
            << " (connection failed or timed out)"
            << '\n';

        ::close(forward_fd);
        return false;
    }

    const bool sent =
        send_all(
            forward_fd,
            wire_cell.data(),
            wire_cell.size()
        );

    if (!sent) {
        std::cerr
            << "Forwarding failed: send to "
            << config.next_hop_address
            << ':'
            << config.next_hop_port
            << '\n';

        ::close(forward_fd);
        return false;
    }

    ::close(forward_fd);

    std::cout
        << "Cell forwarded to "
        << config.next_hop_address
        << ':'
        << config.next_hop_port
        << '\n';

    return true;
}

bool process_connection(
    const int connection_fd,
    const sockaddr_in& peer_address,
    const RelayConfig& config,
    aegis::relay::CircuitStateTable& circuits)
{
    using namespace aegis::protocol;

    char peer_ip[INET_ADDRSTRLEN]{};

    const char* converted =
        ::inet_ntop(
            AF_INET,
            &peer_address.sin_addr,
            peer_ip,
            sizeof(peer_ip)
        );

    std::cout << "Connection accepted from ";

    if (converted != nullptr) {
        std::cout << peer_ip;
    }
    else {
        std::cout << "<unknown>";
    }

    std::cout
        << ':'
        << ntohs(peer_address.sin_port)
        << '\n';

    std::array<std::uint8_t, header_size> header_bytes{};

    if (!receive_exact(
            connection_fd,
            header_bytes.data(),
            header_bytes.size())) {

        std::cerr
            << "Connection rejected: incomplete AegisRoute header\n";

        return false;
    }

    CellHeader decoded_header{};

    if (!deserialize_header(
            header_bytes,
            decoded_header)) {

        std::cerr
            << "Connection rejected: header deserialization failed\n";

        return false;
    }

    const ValidationResult validation =
        validate_header(decoded_header);

    if (!validation.valid()) {
        std::cerr
            << "Connection rejected: header validation failed\n";

        return false;
    }

    std::vector<std::uint8_t> wire_cell{};
    wire_cell.reserve(
        header_size + decoded_header.payload_length
    );

    wire_cell.insert(
        wire_cell.end(),
        header_bytes.begin(),
        header_bytes.end()
    );

    if (decoded_header.payload_length > 0) {
        const std::size_t old_size =
            wire_cell.size();

        wire_cell.resize(
            old_size + decoded_header.payload_length
        );

        if (!receive_exact(
                connection_fd,
                wire_cell.data() + old_size,
                decoded_header.payload_length)) {

            std::cerr
                << "Connection rejected: incomplete AegisRoute payload\n";

            return false;
        }
    }

    Cell cell{};

    const CellParseResult parse_result =
        deserialize_cell(wire_cell, cell);

    if (!parse_result.success()) {
        std::cerr
            << "Connection rejected: cell parsing failed\n";

        return false;
    }

    std::cout
        << "AegisRoute cell received\n"
        << "Circuit ID: "
        << cell.header.circuit_id
        << '\n'
        << "Sequence: "
        << cell.header.sequence_number
        << '\n'
        << "Payload length: "
        << cell.payload.size()
        << '\n'
        << "Cell validation: PASS\n";

    if (cell.header.message_type ==
        MessageType::circuit_create) {

        CircuitCreatePayload create_payload{};

        if (!deserialize_circuit_create(
                cell.payload,
                create_payload)) {

            std::cerr
                << "CIRCUIT_CREATE rejected: invalid payload\n";

            return false;
        }

        if (circuits.contains(
                cell.header.circuit_id)) {

            std::cerr
                << "CIRCUIT_CREATE rejected: circuit "
                << cell.header.circuit_id
                << " already exists\n";

            return false;
        }

        aegis::crypto::X25519KeyPair relay_key_pair{};

        if (!aegis::crypto::x25519_generate_key_pair(
                relay_key_pair)) {

            std::cerr
                << "CIRCUIT_CREATE failed: "
                << "X25519 key generation failed\n";

            return false;
        }

        aegis::crypto::HopKey hop_key{};

        if (!aegis::crypto::derive_hop_key(
                relay_key_pair.private_key,
                create_payload.client_public_key,
                cell.header.circuit_id,
                config.relay_id,
                hop_key)) {

            std::cerr
                << "CIRCUIT_CREATE failed: "
                << "hop-key derivation failed\n";

            return false;
        }

        const auto relay_public_key =
            relay_key_pair.public_key;

        aegis::relay::CircuitState state{};
        state.circuit_id =
            cell.header.circuit_id;
        state.ephemeral_key_pair =
            std::move(relay_key_pair);
        state.hop_key =
            std::move(hop_key);
        state.established =
            true;

        if (!circuits.insert(
                std::move(state))) {

            std::cerr
                << "CIRCUIT_CREATE failed: "
                << "circuit-state insertion failed\n";

            return false;
        }

        CircuitCreatedPayload created_payload{};
        created_payload.relay_public_key =
            relay_public_key;

        const auto serialized_created =
            serialize_circuit_created(
                created_payload
            );

        Cell response{};
        response.header.message_type =
            MessageType::circuit_created;
        response.header.circuit_id =
            cell.header.circuit_id;
        response.header.sequence_number =
            cell.header.sequence_number;

        response.payload.assign(
            serialized_created.begin(),
            serialized_created.end()
        );

        const CellSerializeResult response_result =
            serialize_cell(response);

        if (!response_result.success()) {
            (void)circuits.erase(
                cell.header.circuit_id
            );

            std::cerr
                << "CIRCUIT_CREATE failed: "
                << "response serialization failed\n";

            return false;
        }

        if (!send_all(
                connection_fd,
                response_result.bytes.data(),
                response_result.bytes.size())) {

            (void)circuits.erase(
                cell.header.circuit_id
            );

            std::cerr
                << "CIRCUIT_CREATE failed: "
                << "CIRCUIT_CREATED send failed\n";

            return false;
        }

        std::cout
            << "CIRCUIT_CREATE received\n"
            << "Relay: "
            << config.relay_id
            << '\n'
            << "Circuit "
            << cell.header.circuit_id
            << " established\n"
            << "Ephemeral X25519 keypair generated\n"
            << "Per-hop session key derived\n"
            << "CIRCUIT_CREATED sent\n"
            << "Active circuits: "
            << circuits.size()
            << '\n';

        return true;
    }

    /*
     * Circuit-extension control messages must not be accepted
     * or forwarded without authenticated circuit handling.
     *
     * Reject them until the authenticated extension protocol
     * and downstream handshake verification are implemented.
     */
    if (cell.header.message_type ==
            MessageType::circuit_extend ||
        cell.header.message_type ==
            MessageType::circuit_extended) {

        std::cerr
            << "Circuit extension control rejected: "
            << "authenticated handling not implemented\n";

        return false;
    }

    if (cell.header.message_type ==
        MessageType::relay_data) {

        aegis::relay::CircuitState* circuit =
            circuits.find(
                cell.header.circuit_id
            );

        if (circuit == nullptr ||
            !circuit->established) {

            std::cerr
                << "RELAY_DATA rejected: "
                << "circuit is not established\n";

            return false;
        }

        aegis::crypto::OnionLayer layer{};

        if (!aegis::crypto::deserialize_onion_layer(
                cell.payload,
                layer)) {

            std::cerr
                << "RELAY_DATA rejected: "
                << "invalid onion layer\n";

            return false;
        }

        const auto aad =
            aegis::crypto::make_cell_aad(
                cell.header.protocol_version,
                cell.header.circuit_id,
                cell.header.sequence_number,
                config.relay_id
            );

        std::vector<std::uint8_t> plaintext{};

        if (!aegis::crypto::onion_layer_decrypt(
                circuit->hop_key,
                layer,
                aad,
                plaintext)) {

            std::cerr
                << "RELAY_DATA rejected: "
                << "AEAD authentication failed\n";

            return false;
        }

        std::cout
            << "Encrypted RELAY_DATA authenticated\n"
            << "Relay: "
            << config.relay_id
            << '\n'
            << "Circuit: "
            << cell.header.circuit_id
            << '\n'
            << "Sequence: "
            << cell.header.sequence_number
            << '\n'
            << "Onion layer removed successfully\n"
            << "Recovered plaintext length: "
            << plaintext.size()
            << '\n';

        if (config.has_next_hop()) {
            /*
             * This relay has authenticated and removed exactly
             * its own onion layer. The resulting plaintext is
             * the serialized OnionLayer intended for the next
             * relay.
             *
             * Preserve circuit and sequence metadata, replace
             * only the payload, then serialize a fresh wire cell.
             */
            Cell forwarded_cell{};
            forwarded_cell.header.message_type =
                MessageType::relay_data;
            forwarded_cell.header.circuit_id =
                cell.header.circuit_id;
            forwarded_cell.header.sequence_number =
                cell.header.sequence_number;
            forwarded_cell.payload =
                std::move(plaintext);

            const CellSerializeResult forwarded_result =
                serialize_cell(forwarded_cell);

            if (!forwarded_result.success()) {
                std::cerr
                    << "RELAY_DATA forwarding rejected: "
                    << "inner cell serialization failed\n";

                return false;
            }

            if (!forward_cell(
                    config,
                    forwarded_result.bytes)) {

                std::cerr
                    << "RELAY_DATA forwarding: FAILED\n";

                return false;
            }

            std::cout
                << "Inner onion layer forwarded\n";
        }
        else {
            const std::string recovered(
                plaintext.begin(),
                plaintext.end()
            );

            std::cout
                << "Terminal plaintext: "
                << recovered
                << '\n';
        }

        return true;
    }

    if (config.has_next_hop()) {
        if (!forward_cell(config, wire_cell)) {
            std::cerr
                << "Cell forwarding: FAILED\n";

            return false;
        }

        std::cout
            << "Cell forwarding: PASS\n";
    }
    else {
        std::cout
            << "Terminal relay: cell accepted locally\n";
    }

    return true;
}

} // namespace

int main(int argc, char* argv[])
{
    using namespace aegis::protocol;

    const RelayConfig config =
        parse_config(argc, argv);

    aegis::relay::CircuitStateTable circuits{};

    std::cout
        << aegis::common::project_name
        << " relay "
        << aegis::common::project_version
        << '\n'
        << "Relay ID: "
        << config.relay_id
        << '\n';

    if (config.has_next_hop()) {
        std::cout
            << "Next hop: "
            << config.next_hop_address
            << ':'
            << config.next_hop_port
            << '\n';
    }
    else {
        std::cout
            << "Next hop: NONE\n";
    }

    const int listen_fd =
        ::socket(AF_INET, SOCK_STREAM, 0);

    if (listen_fd < 0) {
        std::cerr
            << "socket() failed: "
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
            << "setsockopt() failed: "
            << std::strerror(errno)
            << '\n';

        ::close(listen_fd);
        return EXIT_FAILURE;
    }

    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_ANY);
    address.sin_port =
        htons(
            static_cast<std::uint16_t>(
                config.listen_port
            )
        );

    if (::bind(
            listen_fd,
            reinterpret_cast<sockaddr*>(&address),
            sizeof(address)) < 0) {

        std::cerr
            << "bind() failed: "
            << std::strerror(errno)
            << '\n';

        ::close(listen_fd);
        return EXIT_FAILURE;
    }

    if (::listen(listen_fd, 16) < 0) {
        std::cerr
            << "listen() failed: "
            << std::strerror(errno)
            << '\n';

        ::close(listen_fd);
        return EXIT_FAILURE;
    }

    std::cout
        << "Listening on 0.0.0.0:"
        << config.listen_port
        << '\n'
        << "Waiting for AegisRoute cell..."
        << std::endl;

    while (true) {
        sockaddr_in peer_address{};
        socklen_t peer_length{sizeof(peer_address)};

        const int connection_fd =
            ::accept(
                listen_fd,
                reinterpret_cast<sockaddr*>(&peer_address),
                &peer_length
            );

        if (connection_fd < 0) {
            if (errno == EINTR) {
                continue;
            }

            std::cerr
                << "accept() failed: "
                << std::strerror(errno)
                << '\n';

            ::close(listen_fd);
            return EXIT_FAILURE;
        }

        if (!configure_socket_timeouts(connection_fd)) {
            std::cerr
                << "Failed to configure connection timeouts\n";

            ::close(connection_fd);
            continue;
        }

        const bool success =
            process_connection(
                connection_fd,
                peer_address,
                config,
                circuits
            );

        ::close(connection_fd);

        if (!success) {
            std::cerr
                << "Connection closed without terminating relay\n";
        }

        std::cout
            << "Waiting for next AegisRoute cell..."
            << std::endl;
    }
}
