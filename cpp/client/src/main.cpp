#include <aegis/common/version.hpp>
#include <aegis/crypto/cell_crypto_context.hpp>
#include <aegis/crypto/hop_key.hpp>
#include <aegis/crypto/onion_layer.hpp>
#include <aegis/crypto/x25519.hpp>
#include <aegis/protocol/cell.hpp>
#include <aegis/protocol/cell_serialization.hpp>
#include <aegis/protocol/circuit_handshake.hpp>
#include <aegis/protocol/constants.hpp>
#include <aegis/protocol/message_type.hpp>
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
#include <vector>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

namespace {

constexpr std::string_view default_server_address{"127.0.0.1"};
constexpr int default_server_port{7000};
constexpr std::string_view default_relay_id{"A1"};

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

bool receive_exact(
    const int socket_fd,
    std::uint8_t* data,
    const std::size_t size)
{
    std::size_t total_received{0};

    while (total_received < size) {
        const ssize_t received =
            ::recv(
                socket_fd,
                data + total_received,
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

bool receive_cell(
    const int socket_fd,
    aegis::protocol::Cell& cell)
{
    using namespace aegis::protocol;

    std::array<std::uint8_t, header_size> header_bytes{};

    if (!receive_exact(
            socket_fd,
            header_bytes.data(),
            header_bytes.size())) {

        return false;
    }

    CellHeader header{};

    if (!deserialize_header(
            header_bytes,
            header)) {

        return false;
    }

    const ValidationResult validation =
        validate_header(header);

    if (!validation.valid()) {
        return false;
    }

    std::vector<std::uint8_t> wire_cell{};
    wire_cell.reserve(
        header_size + header.payload_length
    );

    wire_cell.insert(
        wire_cell.end(),
        header_bytes.begin(),
        header_bytes.end()
    );

    if (header.payload_length > 0) {
        const std::size_t old_size =
            wire_cell.size();

        wire_cell.resize(
            old_size + header.payload_length
        );

        if (!receive_exact(
                socket_fd,
                wire_cell.data() + old_size,
                header.payload_length)) {

            return false;
        }
    }

    Cell candidate{};

    const CellParseResult result =
        deserialize_cell(
            wire_cell,
            candidate
        );

    if (!result.success()) {
        return false;
    }

    cell = std::move(candidate);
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

            if (server_port < 1 ||
                server_port > 65535) {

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

    const std::string_view relay_id =
        argc >= 4
            ? std::string_view{argv[3]}
            : default_relay_id;

    if (relay_id.empty()) {
        std::cerr << "Relay ID cannot be empty\n";
        return EXIT_FAILURE;
    }

    constexpr aegis::common::CircuitId circuit_id{42};
    constexpr aegis::common::SequenceNumber sequence{1};

    aegis::crypto::X25519KeyPair client_key_pair{};

    if (!aegis::crypto::x25519_generate_key_pair(
            client_key_pair)) {

        std::cerr
            << "Client X25519 key generation failed\n";

        return EXIT_FAILURE;
    }

    CircuitCreatePayload create_payload{};
    create_payload.client_public_key =
        client_key_pair.public_key;

    const auto serialized_create =
        serialize_circuit_create(
            create_payload
        );

    Cell request{};
    request.header.message_type =
        MessageType::circuit_create;
    request.header.circuit_id =
        circuit_id;
    request.header.sequence_number =
        sequence;

    request.payload.assign(
        serialized_create.begin(),
        serialized_create.end()
    );

    const CellSerializeResult request_result =
        serialize_cell(request);

    if (!request_result.success()) {
        std::cerr
            << "CIRCUIT_CREATE serialization failed\n";

        return EXIT_FAILURE;
    }

    std::cout
        << aegis::common::project_name
        << " client "
        << aegis::common::project_version
        << '\n'
        << "Target relay: "
        << relay_id
        << '\n'
        << "Circuit ID: "
        << circuit_id
        << '\n'
        << "Ephemeral X25519 keypair generated\n"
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
    address.sin_port =
        htons(
            static_cast<std::uint16_t>(
                server_port
            )
        );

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
        << "Sending CIRCUIT_CREATE\n";

    if (!send_all(
            socket_fd,
            request_result.bytes.data(),
            request_result.bytes.size())) {

        std::cerr
            << "Failed to send CIRCUIT_CREATE: "
            << std::strerror(errno)
            << '\n';

        ::close(socket_fd);
        return EXIT_FAILURE;
    }

    Cell response{};

    if (!receive_cell(
            socket_fd,
            response)) {

        std::cerr
            << "Failed to receive valid CIRCUIT_CREATED\n";

        ::close(socket_fd);
        return EXIT_FAILURE;
    }

    ::close(socket_fd);

    if (response.header.message_type !=
        MessageType::circuit_created) {

        std::cerr
            << "Unexpected response message type\n";

        return EXIT_FAILURE;
    }

    if (response.header.circuit_id != circuit_id) {
        std::cerr
            << "CIRCUIT_CREATED circuit ID mismatch\n";

        return EXIT_FAILURE;
    }

    if (response.header.sequence_number != sequence) {
        std::cerr
            << "CIRCUIT_CREATED sequence mismatch\n";

        return EXIT_FAILURE;
    }

    CircuitCreatedPayload created_payload{};

    if (!deserialize_circuit_created(
            response.payload,
            created_payload)) {

        std::cerr
            << "Invalid CIRCUIT_CREATED payload\n";

        return EXIT_FAILURE;
    }

    aegis::crypto::HopKey hop_key{};

    if (!aegis::crypto::derive_hop_key(
            client_key_pair.private_key,
            created_payload.relay_public_key,
            circuit_id,
            relay_id,
            hop_key)) {

        std::cerr
            << "Client hop-key derivation failed\n";

        return EXIT_FAILURE;
    }

    std::cout
        << "CIRCUIT_CREATED received\n"
        << "Relay public key accepted\n"
        << "Per-hop session key derived locally\n"
        << "Circuit "
        << circuit_id
        << " established with relay "
        << relay_id
        << '\n';

    constexpr aegis::common::SequenceNumber
        data_sequence{2};

    constexpr std::string_view test_message{
        "AEGISROUTE TEST MESSAGE 001"
    };

    const auto nonce =
        aegis::crypto::make_cell_nonce(
            data_sequence
        );

    const auto aad =
        aegis::crypto::make_cell_aad(
            aegis::protocol::version,
            circuit_id,
            data_sequence,
            relay_id
        );

    const std::span<const std::uint8_t>
        plaintext{
            reinterpret_cast<const std::uint8_t*>(
                test_message.data()
            ),
            test_message.size()
        };

    aegis::crypto::OnionLayer layer{};

    if (!aegis::crypto::onion_layer_encrypt(
            hop_key,
            nonce,
            plaintext,
            aad,
            layer)) {

        std::cerr
            << "Failed to encrypt RELAY_DATA\n";

        return EXIT_FAILURE;
    }

    aegis::crypto::SerializedOnionLayer
        serialized_layer{};

    if (!aegis::crypto::serialize_onion_layer(
            layer,
            serialized_layer)) {

        std::cerr
            << "Failed to serialize onion layer\n";

        return EXIT_FAILURE;
    }

    Cell data_cell{};

    data_cell.header.message_type =
        MessageType::relay_data;

    data_cell.header.circuit_id =
        circuit_id;

    data_cell.header.sequence_number =
        data_sequence;

    data_cell.payload =
        std::move(serialized_layer);

    const auto data_result =
        serialize_cell(data_cell);

    if (!data_result.success()) {
        std::cerr
            << "Failed to serialize RELAY_DATA cell\n";

        return EXIT_FAILURE;
    }

    const int data_socket =
        ::socket(
            AF_INET,
            SOCK_STREAM,
            0
        );

    if (data_socket < 0) {
        std::cerr
            << "Failed to create RELAY_DATA socket: "
            << std::strerror(errno)
            << '\n';

        return EXIT_FAILURE;
    }

    sockaddr_in data_address{};
    data_address.sin_family = AF_INET;
    data_address.sin_port = htons(server_port);

    if (::inet_pton(
            AF_INET,
            server_address.data(),
            &data_address.sin_addr) != 1) {

        std::cerr
            << "Invalid target address\n";

        ::close(data_socket);
        return EXIT_FAILURE;
    }

    if (::connect(
            data_socket,
            reinterpret_cast<sockaddr*>(
                &data_address
            ),
            sizeof(data_address)) < 0) {

        std::cerr
            << "RELAY_DATA connection failed: "
            << std::strerror(errno)
            << '\n';

        ::close(data_socket);
        return EXIT_FAILURE;
    }

    std::cout
        << "Encrypted RELAY_DATA prepared\n"
        << "Plaintext bytes: "
        << test_message.size()
        << '\n'
        << "Wire payload bytes: "
        << data_cell.payload.size()
        << '\n'
        << "Sending RELAY_DATA sequence "
        << data_sequence
        << '\n';

    if (!send_all(
            data_socket,
            data_result.bytes.data(),
            data_result.bytes.size())) {

        std::cerr
            << "Failed to send RELAY_DATA: "
            << std::strerror(errno)
            << '\n';

        ::close(data_socket);
        return EXIT_FAILURE;
    }

    ::close(data_socket);

    std::cout
        << "Encrypted RELAY_DATA sent\n";

    return EXIT_SUCCESS;
}
