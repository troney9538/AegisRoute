#include "circuit_retirement.hpp"
#include "circuit_state.hpp"
#include "hybrid_create_v2.hpp"

#include <cerrno>
#include <cstdlib>
#include <fcntl.h>
#include <sys/stat.h>
#include "tcp_connect.hpp"
#include "tcp_endpoint.hpp"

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
#include <poll.h>
#include <unistd.h>

namespace {

constexpr int default_port{7000};
constexpr std::string_view default_relay_id{"UNASSIGNED"};

struct RelaySigningKeys
{
    aegis::crypto::Ed25519PrivateKey ed25519{};
    aegis::crypto::MlDsa65PrivateKey ml_dsa{};
};

bool load_relay_signing_keys(const char* path, RelaySigningKeys& keys)
{
    const int fd = ::open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return false;

    struct CloseFile {
        int fd;
        ~CloseFile() { ::close(fd); }
    } file{fd};

    struct stat info{};
    if (::fstat(fd, &info) != 0 ||
        !S_ISREG(info.st_mode) ||
        info.st_uid != ::geteuid() ||
        info.st_nlink != 1 ||
        (info.st_mode & (S_IRWXG | S_IRWXO)) != 0 ||
        info.st_size != static_cast<off_t>(keys.ed25519.size() + keys.ml_dsa.size())) {
        return false;
    }

    const auto read_key = [fd](auto& key) {
        std::size_t offset = 0;
        while (offset < key.size()) {
            const auto count = ::read(fd, key.data() + offset, key.size() - offset);
            if (count < 0 && errno == EINTR)
                continue;
            if (count <= 0)
                return false;
            offset += static_cast<std::size_t>(count);
        }
        return true;
    };

    return read_key(keys.ed25519) && read_key(keys.ml_dsa);
}

struct RelayConfig
{
    int listen_port{default_port};
    bool listen_ipv6{false};
    bool listen_dual_stack{false};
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

        if (argument == "--listen-dual-stack") {
            config.listen_dual_stack = true;
            continue;
        }

        if (argument == "--listen-ipv6") {
            config.listen_ipv6 = true;
            continue;
        }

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

            aegis::relay::TcpEndpoint endpoint{};

            if (!aegis::relay::parse_tcp_endpoint(
                    value,
                    endpoint)) {

                std::cerr
                    << "Invalid next hop: "
                    << value
                    << '\n';

                std::exit(EXIT_FAILURE);
            }

            const std::size_t separator =
                value.rfind(':');

            config.next_hop_address =
                value.substr(0, separator);

            if (endpoint.family == AF_INET6) {
                config.next_hop_address =
                    value.substr(1, separator - 2);
            }

            if (endpoint.family == AF_INET) {
                const auto* address =
                    reinterpret_cast<const sockaddr_in*>(
                        &endpoint.address);

                config.next_hop_port =
                    ntohs(address->sin_port);
            }
            else {
                const auto* address =
                    reinterpret_cast<const sockaddr_in6*>(
                        &endpoint.address);

                config.next_hop_port =
                    ntohs(address->sin6_port);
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

    const std::string endpoint_text =
        config.next_hop_address.find(':') !=
                std::string::npos
            ? "[" + config.next_hop_address + "]:" +
                std::to_string(config.next_hop_port)
            : config.next_hop_address + ":" +
                std::to_string(config.next_hop_port);

    aegis::relay::TcpEndpoint endpoint{};

    if (!aegis::relay::parse_tcp_endpoint(
            endpoint_text,
            endpoint)) {

        std::cerr
            << "Forwarding failed: invalid next hop "
            << endpoint_text
            << '\n';

        return false;
    }

    const int forward_fd =
        ::socket(endpoint.family, SOCK_STREAM, 0);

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

    const auto* destination =
        reinterpret_cast<const sockaddr*>(
            &endpoint.address);

    if (!aegis::relay::connect_with_timeout(
            forward_fd,
            destination,
            endpoint.length,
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
    const sockaddr_storage& peer_address,
    const RelayConfig& config,
    aegis::relay::CircuitStateTable& circuits,
    const RelaySigningKeys* signing_keys)
{
    using namespace aegis::protocol;

    char peer_ip[INET6_ADDRSTRLEN]{};
    const void* address_bytes{nullptr};
    std::uint16_t peer_port{0};

    if (peer_address.ss_family == AF_INET) {
        const auto* ipv4 =
            reinterpret_cast<const sockaddr_in*>(
                &peer_address);

        address_bytes = &ipv4->sin_addr;
        peer_port = ntohs(ipv4->sin_port);
    }
    else if (peer_address.ss_family == AF_INET6) {
        const auto* ipv6 =
            reinterpret_cast<const sockaddr_in6*>(
                &peer_address);

        address_bytes = &ipv6->sin6_addr;
        peer_port = ntohs(ipv6->sin6_port);
    }

    const char* converted{nullptr};

    if (address_bytes != nullptr) {
        converted = ::inet_ntop(
            peer_address.ss_family,
            address_bytes,
            peer_ip,
            sizeof(peer_ip)
        );
    }

    std::cout << "Connection accepted from ";

    if (converted != nullptr) {
        if (peer_address.ss_family == AF_INET6) {
            std::cout << '[' << peer_ip << ']';
        }
        else {
            std::cout << peer_ip;
        }
    }
    else {
        std::cout << "<unknown>";
    }

    std::cout
        << ':'
        << peer_port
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

    const auto pending_count = circuits.prune_pending(
        aegis::relay::PendingHybridConfirmation::Clock::now());

    if (cell.header.protocol_version == hybrid_protocol_version &&
        cell.header.message_type == MessageType::circuit_create) {
        constexpr std::size_t max_pending_circuits = 64;
        const auto circuit_id = cell.header.circuit_id;
        if (signing_keys == nullptr || pending_count >= max_pending_circuits ||
            circuits.contains(circuit_id)) {
            return false;
        }

        CircuitCreateV2Payload request{};
        CircuitCreatedV2Payload reply{};
        aegis::relay::CircuitState pending{};
        if (!deserialize_circuit_create_v2(cell.payload, request) ||
            !aegis::relay::prepare_hybrid_create_v2(
                request, circuit_id, cell.header.sequence_number,
                config.relay_id, signing_keys->ed25519, signing_keys->ml_dsa,
                pending, reply)) {
            return false;
        }

        Cell response{};
        response.header.protocol_version = hybrid_protocol_version;
        response.header.message_type = MessageType::circuit_created;
        response.header.circuit_id = circuit_id;
        response.header.sequence_number = cell.header.sequence_number;
        const auto payload = serialize_circuit_created_v2(reply);
        response.payload.assign(payload.begin(), payload.end());

        const auto wire = serialize_cell(response);
        if (!wire.success() || !circuits.insert(std::move(pending)))
            return false;

        if (!send_all(connection_fd, wire.bytes.data(), wire.bytes.size())) {
            (void)circuits.erase(circuit_id);
            return false;
        }

        return true;
    }

    if (cell.header.message_type == MessageType::circuit_confirm) {
        using aegis::relay::HandshakeState;
        using aegis::relay::PendingHybridConfirmation;

        const auto circuit_id = cell.header.circuit_id;
        auto* circuit = circuits.find(circuit_id);
        if (cell.header.protocol_version != hybrid_protocol_version ||
            circuit == nullptr || circuit->established ||
            circuit->handshake_state != HandshakeState::key_confirmation_pending ||
            !circuit->pending_hybrid) {
            return false;
        }

        const auto now = PendingHybridConfirmation::Clock::now();
        const auto& pending = *circuit->pending_hybrid;
        if (now >= pending.expires_at) {
            (void)circuits.erase(circuit_id);
            return false;
        }
        if (!pending.matches(cell.header.sequence_number, cell.payload, now))
            return false;

        Cell response{};
        response.header.protocol_version = hybrid_protocol_version;
        response.header.message_type = MessageType::circuit_confirmed;
        response.header.circuit_id = circuit_id;
        response.header.sequence_number = cell.header.sequence_number;
        response.payload.assign(
            pending.acknowledgment.begin(), pending.acknowledgment.end());

        const auto wire = serialize_cell(response);
        if (!wire.success() ||
            !send_all(connection_fd, wire.bytes.data(), wire.bytes.size()) ||
            !circuit->transition_handshake(HandshakeState::established)) {
            (void)circuits.erase(circuit_id);
            return false;
        }

        circuit->pending_hybrid.reset();
        circuit->established = true;
        std::cout << "Hybrid circuit " << circuit_id << " confirmed\n";
        return true;
    }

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

        aegis::relay::CircuitState state{};
        state.circuit_id = cell.header.circuit_id;

        if (!aegis::crypto::derive_hop_key(
                relay_key_pair.private_key,
                create_payload.client_public_key,
                cell.header.circuit_id,
                config.relay_id,
                state.hop_key)) {

            std::cerr
                << "CIRCUIT_CREATE failed: "
                << "hop-key derivation failed\n";

            return false;
        }

        const auto relay_public_key =
            relay_key_pair.public_key;

        relay_key_pair.private_key.clear();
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

    if (cell.header.message_type == MessageType::circuit_destroy) {
        const auto* circuit = circuits.find(cell.header.circuit_id);
        if (circuit == nullptr || !circuit->established ||
            !aegis::relay::verify_retirement(cell, config.relay_id, circuit->hop_key)) {
            std::cerr << "CIRCUIT_DESTROY rejected\n";
            return false;
        }

        (void)circuits.erase(cell.header.circuit_id);
        std::cout << "Circuit " << cell.header.circuit_id << " retired\n";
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

    const char* key_path = std::getenv("AEGIS_RELAY_HYBRID_KEY_FILE");
    RelaySigningKeys signing_keys{};
    if (key_path != nullptr && !load_relay_signing_keys(key_path, signing_keys)) {
        std::cerr << "Could not load relay hybrid signing keys\\n";
        return EXIT_FAILURE;
    }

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

    auto create_listener = [&](int family) -> int {
        const int fd = ::socket(family, SOCK_STREAM, 0);

        if (fd < 0) {
            std::cerr << "socket() failed: "
                      << std::strerror(errno) << '\n';
            return -1;
        }

        int reuse_address = 1;

        if (::setsockopt(
                fd, SOL_SOCKET, SO_REUSEADDR,
                &reuse_address, sizeof(reuse_address)) < 0) {
            std::cerr << "SO_REUSEADDR failed\n";
            ::close(fd);
            return -1;
        }

        sockaddr_storage address{};
        socklen_t address_length = 0;

        if (family == AF_INET6) {
            int ipv6_only = 1;

            if (::setsockopt(
                    fd, IPPROTO_IPV6, IPV6_V6ONLY,
                    &ipv6_only, sizeof(ipv6_only)) < 0) {
                std::cerr << "IPV6_V6ONLY failed\n";
                ::close(fd);
                return -1;
            }

            sockaddr_in6 addr{};
            addr.sin6_family = AF_INET6;
            addr.sin6_addr = in6addr_any;
            addr.sin6_port = htons(
                static_cast<std::uint16_t>(config.listen_port));

            std::memcpy(&address, &addr, sizeof(addr));
            address_length = sizeof(addr);
        }
        else {
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_ANY);
            addr.sin_port = htons(
                static_cast<std::uint16_t>(config.listen_port));

            std::memcpy(&address, &addr, sizeof(addr));
            address_length = sizeof(addr);
        }

        if (::bind(
                fd,
                reinterpret_cast<sockaddr*>(&address),
                address_length) < 0) {
            std::cerr << "bind() failed: "
                      << std::strerror(errno) << '\n';
            ::close(fd);
            return -1;
        }

        if (::listen(fd, 16) < 0) {
            std::cerr << "listen() failed: "
                      << std::strerror(errno) << '\n';
            ::close(fd);
            return -1;
        }

        return fd;
    };

    std::vector<pollfd> listeners{};

    if (!config.listen_ipv6 || config.listen_dual_stack) {
        const int fd = create_listener(AF_INET);
        if (fd < 0) {
            return EXIT_FAILURE;
        }
        listeners.push_back(pollfd{fd, POLLIN, 0});
    }

    if (config.listen_ipv6 || config.listen_dual_stack) {
        const int fd = create_listener(AF_INET6);
        if (fd < 0) {
            for (const auto& listener : listeners) {
                ::close(listener.fd);
            }
            return EXIT_FAILURE;
        }
        listeners.push_back(pollfd{fd, POLLIN, 0});
    }

    std::cout << "Listening on "
              << (config.listen_dual_stack
                      ? "IPv4 and IPv6"
                      : config.listen_ipv6 ? "IPv6" : "IPv4")
              << " port " << config.listen_port
              << std::endl;

    while (true) {
        for (auto& listener : listeners) {
            listener.revents = 0;
        }

        const int ready = ::poll(
            listeners.data(),
            static_cast<nfds_t>(listeners.size()),
            -1);

        if (ready < 0) {
            if (errno == EINTR) {
                continue;
            }

            std::cerr << "poll() failed: "
                      << std::strerror(errno) << '\n';
            break;
        }

        for (const auto& listener : listeners) {
            if (listener.revents & (POLLERR | POLLHUP | POLLNVAL)) {
                std::cerr << "Listener socket error\n";
                for (const auto& item : listeners) {
                    ::close(item.fd);
                }
                return EXIT_FAILURE;
            }

            if (!(listener.revents & POLLIN)) {
                continue;
            }

            sockaddr_storage peer_address{};
            socklen_t peer_length{sizeof(peer_address)};

            const int connection_fd = ::accept(
                listener.fd,
                reinterpret_cast<sockaddr*>(&peer_address),
                &peer_length);

        if (connection_fd < 0) {
            if (errno == EINTR) {
                continue;
            }

            std::cerr
                << "accept() failed: "
                << std::strerror(errno)
                << '\n';

            continue;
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
                circuits,
                key_path != nullptr ? &signing_keys : nullptr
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

    for (const auto& listener : listeners) {
        ::close(listener.fd);
    }

    return EXIT_FAILURE;
}
