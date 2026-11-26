#include <aegis/crypto/hybrid_confirmation_v2.hpp>
#include <aegis/crypto/hybrid_signature.hpp>
#include <aegis/crypto/hybrid_transcript.hpp>
#include <aegis/protocol/circuit_create_v2.hpp>
#include <aegis/protocol/circuit_created_v2.hpp>
#include <aegis/protocol/constants.hpp>

#include <algorithm>
#include <cstdlib>
#include <fstream>
#include <sys/time.h>

#include <aegis/control/controller_policy_client.hpp>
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
#include <utility>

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

struct RelayEndpoint
{
    std::string address{};
    int port{0};
    std::string relay_id{};
};

[[nodiscard]]
bool connect_to_endpoint(
    const RelayEndpoint& endpoint,
    int& socket_fd)
{
    socket_fd =
        ::socket(AF_INET, SOCK_STREAM, 0);

    if (socket_fd < 0) {
        std::cerr
            << "socket() failed for "
            << endpoint.relay_id
            << ": "
            << std::strerror(errno)
            << '\n';

        return false;
    }

    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port =
        htons(
            static_cast<std::uint16_t>(
                endpoint.port
            )
        );

    if (::inet_pton(
            AF_INET,
            endpoint.address.data(),
            &address.sin_addr) != 1) {

        std::cerr
            << "Invalid address for "
            << endpoint.relay_id
            << '\n';

        ::close(socket_fd);
        socket_fd = -1;
        return false;
    }

    if (::connect(
            socket_fd,
            reinterpret_cast<sockaddr*>(
                &address
            ),
            sizeof(address)) < 0) {

        std::cerr
            << "Connection to "
            << endpoint.relay_id
            << " failed: "
            << std::strerror(errno)
            << '\n';

        ::close(socket_fd);
        socket_fd = -1;
        return false;
    }

    return true;
}

[[nodiscard]]
bool establish_hybrid_hop(
    const RelayEndpoint& endpoint,
    aegis::common::CircuitId circuit_id,
    aegis::common::SequenceNumber sequence,
    const char* trust_directory,
    aegis::crypto::HopKey& hop_key)
{
    using namespace aegis::crypto;
    using namespace aegis::protocol;
    using Sender = HybridConfirmationSender;

    const auto& relay_id = endpoint.relay_id;
    if (*trust_directory == '\0' || relay_id.empty() || relay_id.size() > 32 ||
        relay_id.find_first_not_of(
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
            != std::string::npos) {
        return false;
    }

    HybridPublicKeys trusted{};
    std::ifstream pin(
        std::string(trust_directory) + "/" + relay_id + ".pub",
        std::ios::binary);
    if (!pin.read(reinterpret_cast<char*>(trusted.ed25519.data()),
                  trusted.ed25519.size()) ||
        !pin.read(reinterpret_cast<char*>(trusted.ml_dsa_65.data()),
                  trusted.ml_dsa_65.size())) {
        return false;
    }
    char extra{};
    if (pin.get(extra) || !pin.eof() || pin.bad())
        return false;

    const auto exchange = [&](MessageType request_type, MessageType reply_type,
                              std::span<const std::uint8_t> payload,
                              Cell& reply) {
        Cell request{};
        request.header.protocol_version = hybrid_protocol_version;
        request.header.message_type = request_type;
        request.header.circuit_id = circuit_id;
        request.header.sequence_number = sequence;
        request.payload.assign(payload.begin(), payload.end());
        const auto wire = serialize_cell(request);
        if (!wire.success())
            return false;

        int fd{-1};
        if (!connect_to_endpoint(endpoint, fd))
            return false;
        struct CloseSocket {
            int fd;
            ~CloseSocket() { ::close(fd); }
        } socket{fd};

        const timeval timeout{3, 0};
        return ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO,
                            &timeout, sizeof(timeout)) == 0 &&
            ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO,
                         &timeout, sizeof(timeout)) == 0 &&
            send_all(fd, wire.bytes.data(), wire.bytes.size()) &&
            receive_cell(fd, reply) &&
            reply.header.protocol_version == hybrid_protocol_version &&
            reply.header.message_type == reply_type &&
            reply.header.circuit_id == circuit_id &&
            reply.header.sequence_number == sequence;
    };

    X25519KeyPair x25519{};
    MlKem768KeyPair kem{};
    if (!x25519_generate_key_pair(x25519) ||
        !ml_kem_768_generate_key_pair(kem)) {
        return false;
    }

    const CircuitCreateV2Payload create{x25519.public_key, kem.public_key};
    const auto request_bytes = serialize_circuit_create_v2(create);
    Cell created{};
    CircuitCreatedV2Payload reply{};
    if (!exchange(MessageType::circuit_create, MessageType::circuit_created,
                  request_bytes, created) ||
        !deserialize_circuit_created_v2(created.payload, reply)) {
        return false;
    }

    const HybridHandshakeTranscript transcript{
        hybrid_protocol_version, circuit_id, relay_id,
        x25519.public_key, reply.relay_x25519_public_key,
        kem.public_key, reply.ml_kem_768_ciphertext
    };
    const HybridSignature signature{reply.ed25519_signature, reply.ml_dsa_65_signature};
    HybridTranscriptHash hash{};
    X25519SharedSecret x25519_secret{};
    MlKem768SharedSecret kem_secret{};
    HkdfSha256Key confirmation_key{};
    if (!compute_hybrid_transcript_hash_v2(transcript, hash) ||
        !hybrid_verify(trusted, hash, signature) ||
        !x25519_derive_shared_secret(
            x25519.private_key, reply.relay_x25519_public_key, x25519_secret) ||
        !ml_kem_768_decapsulate(
            kem.private_key, reply.ml_kem_768_ciphertext, kem_secret) ||
        !derive_hybrid_confirmation_key_v2(
            x25519_secret, kem_secret, hash, confirmation_key)) {
        return false;
    }

    const std::span<const std::uint8_t, 32> key_bytes{
        confirmation_key.data(), confirmation_key.size()};
    HybridConfirmationTagV2 client_tag{};
    HybridTrafficKeys traffic_keys{};
    if (!verify_hybrid_confirmation_v2(
            key_bytes, hash, Sender::relay, reply.relay_confirmation) ||
        !make_hybrid_confirmation_v2(key_bytes, hash, Sender::client, client_tag) ||
        !derive_hybrid_traffic_keys_v2(
            x25519_secret, kem_secret, hash, circuit_id, relay_id, traffic_keys)) {
        return false;
    }

    Cell confirmed{};
    HybridConfirmationTagV2 acknowledgment{};
    if (!exchange(MessageType::circuit_confirm, MessageType::circuit_confirmed,
                  client_tag, confirmed) ||
        confirmed.payload.size() != acknowledgment.size()) {
        return false;
    }
    std::copy(confirmed.payload.begin(), confirmed.payload.end(), acknowledgment.begin());
    if (!verify_hybrid_confirmation_v2(
            key_bytes, hash, Sender::relay_acknowledgment, acknowledgment)) {
        return false;
    }

    static_assert(sizeof(HopKey) == hkdf_sha256_key_size);
    std::copy_n(traffic_keys.forward_key.data(), traffic_keys.forward_key.size(),
                hop_key.data());
    std::cout << relay_id << ": hybrid circuit " << circuit_id << " confirmed\n";
    return true;
}

bool establish_hop(
    const RelayEndpoint& endpoint,
    const aegis::common::CircuitId circuit_id,
    const aegis::common::SequenceNumber sequence,
    aegis::crypto::HopKey& hop_key)
{
    using namespace aegis::protocol;

    if (const char* trust_directory = std::getenv("AEGIS_HYBRID_TRUST_DIR")) {
        if (!establish_hybrid_hop(
                endpoint, circuit_id, sequence, trust_directory, hop_key)) {
            std::cerr << endpoint.relay_id << ": required hybrid handshake failed\n";
            return false;
        }
        return true;
    }

    aegis::crypto::X25519KeyPair
        client_key_pair{};

    if (!aegis::crypto::x25519_generate_key_pair(
            client_key_pair)) {

        std::cerr
            << endpoint.relay_id
            << ": client X25519 key generation failed\n";

        return false;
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
            << endpoint.relay_id
            << ": CIRCUIT_CREATE serialization failed\n";

        return false;
    }

    int socket_fd{-1};

    if (!connect_to_endpoint(
            endpoint,
            socket_fd)) {

        return false;
    }

    std::cout
        << "Establishing circuit "
        << circuit_id
        << " with "
        << endpoint.relay_id
        << " at "
        << endpoint.address
        << ':'
        << endpoint.port
        << '\n';

    if (!send_all(
            socket_fd,
            request_result.bytes.data(),
            request_result.bytes.size())) {

        std::cerr
            << endpoint.relay_id
            << ": failed to send CIRCUIT_CREATE\n";

        ::close(socket_fd);
        return false;
    }

    Cell response{};

    if (!receive_cell(
            socket_fd,
            response)) {

        std::cerr
            << endpoint.relay_id
            << ": failed to receive CIRCUIT_CREATED\n";

        ::close(socket_fd);
        return false;
    }

    ::close(socket_fd);

    if (response.header.message_type !=
        MessageType::circuit_created) {

        std::cerr
            << endpoint.relay_id
            << ": unexpected response type\n";

        return false;
    }

    if (response.header.circuit_id !=
        circuit_id) {

        std::cerr
            << endpoint.relay_id
            << ": circuit ID mismatch\n";

        return false;
    }

    if (response.header.sequence_number !=
        sequence) {

        std::cerr
            << endpoint.relay_id
            << ": handshake sequence mismatch\n";

        return false;
    }

    CircuitCreatedPayload created_payload{};

    if (!deserialize_circuit_created(
            response.payload,
            created_payload)) {

        std::cerr
            << endpoint.relay_id
            << ": invalid CIRCUIT_CREATED payload\n";

        return false;
    }

    aegis::crypto::HopKey candidate_key{};

    if (!aegis::crypto::derive_hop_key(
            client_key_pair.private_key,
            created_payload.relay_public_key,
            circuit_id,
            endpoint.relay_id,
            candidate_key)) {

        std::cerr
            << endpoint.relay_id
            << ": hop-key derivation failed\n";

        return false;
    }

    client_key_pair.private_key.clear();
    hop_key = std::move(candidate_key);

    std::cout
        << endpoint.relay_id
        << ": CIRCUIT_CREATED accepted\n"
        << endpoint.relay_id
        << ": independent hop key established\n";

    return true;
}

[[nodiscard]]
bool build_onion_layer(
    const aegis::crypto::HopKey& hop_key,
    const std::string_view relay_id,
    const aegis::common::CircuitId circuit_id,
    const aegis::common::SequenceNumber sequence,
    const std::span<const std::uint8_t> plaintext,
    aegis::crypto::SerializedOnionLayer& serialized)
{
    const auto nonce =
        aegis::crypto::make_cell_nonce(
            sequence
        );

    const auto aad =
        aegis::crypto::make_cell_aad(
            aegis::protocol::version,
            circuit_id,
            sequence,
            relay_id
        );

    aegis::crypto::OnionLayer layer{};

    if (!aegis::crypto::onion_layer_encrypt(
            hop_key,
            nonce,
            plaintext,
            aad,
            layer)) {

        return false;
    }

    return aegis::crypto::serialize_onion_layer(
        layer,
        serialized
    );
}

[[nodiscard]]
bool send_relay_data(
    const RelayEndpoint& entry,
    const aegis::common::CircuitId circuit_id,
    const aegis::common::SequenceNumber sequence,
    aegis::crypto::SerializedOnionLayer payload)
{
    using namespace aegis::protocol;

    Cell data_cell{};
    data_cell.header.message_type =
        MessageType::relay_data;
    data_cell.header.circuit_id =
        circuit_id;
    data_cell.header.sequence_number =
        sequence;
    data_cell.payload =
        std::move(payload);

    const CellSerializeResult result =
        serialize_cell(data_cell);

    if (!result.success()) {
        std::cerr
            << "Failed to serialize RELAY_DATA\n";

        return false;
    }

    int socket_fd{-1};

    if (!connect_to_endpoint(
            entry,
            socket_fd)) {

        return false;
    }

    const bool sent =
        send_all(
            socket_fd,
            result.bytes.data(),
            result.bytes.size()
        );

    if (!sent) {
        std::cerr
            << "Failed to send RELAY_DATA to "
            << entry.relay_id
            << '\n';
    }

    ::close(socket_fd);
    return sent;
}

int main(int argc, char* argv[])
{
    aegis::common::CircuitId
        circuit_id{42};

    /*
     * Focused multi-domain transport integration test:
     *
     * Client
     *   -> Router-A (Domain A)
     *   -> Router-B (A-B transport / Domain B)
     *   -> B1
     *
     * The routers transport the CIRCUIT_CREATE and
     * CIRCUIT_CREATED cells without participating in
     * X25519/HKDF key establishment.
     */
    if ((argc == 2 || argc == 3 || argc == 5) &&
        std::string_view{argv[1]} == "--ab-test") {

        if (argc >= 3) {
            try {
                const std::string value{argv[2]};
                std::size_t consumed{0};

                const unsigned long long parsed =
                    std::stoull(value, &consumed, 10);

                if (consumed != value.size() || parsed == 0) {
                    throw std::invalid_argument{
                        "invalid circuit ID"
                    };
                }

                circuit_id =
                    static_cast<aegis::common::CircuitId>(
                        parsed);
            }
            catch (const std::exception&) {
                std::cerr
                    << "Invalid circuit ID: "
                    << argv[2]
                    << '\n';

                return EXIT_FAILURE;
            }
        }

        std::string ingress_address{"10.60.20.10"};
        int ingress_port{7000};

        if (argc == 5) {
            if (std::string_view{argv[3]} != "--ingress") {
                std::cerr << "Expected --ingress option\n";
                return EXIT_FAILURE;
            }

            const std::string endpoint{argv[4]};
            const auto separator = endpoint.rfind(':');

            if (separator == std::string::npos ||
                separator == 0 ||
                separator + 1 >= endpoint.size()) {
                std::cerr << "Invalid ingress endpoint\n";
                return EXIT_FAILURE;
            }

            ingress_address = endpoint.substr(0, separator);

            in_addr parsed_address{};
            if (::inet_pton(
                    AF_INET,
                    ingress_address.c_str(),
                    &parsed_address) != 1) {
                std::cerr << "Invalid ingress IPv4 address\n";
                return EXIT_FAILURE;
            }

            try {
                const std::string port_text =
                    endpoint.substr(separator + 1);
                std::size_t consumed{0};
                const int parsed_port =
                    std::stoi(port_text, &consumed, 10);

                if (consumed != port_text.size() ||
                    parsed_port < 1 || parsed_port > 65535) {
                    throw std::invalid_argument{"invalid port"};
                }

                ingress_port = parsed_port;
            }
            catch (const std::exception&) {
                std::cerr << "Invalid ingress port\n";
                return EXIT_FAILURE;
            }
        }

        const RelayEndpoint b1{
            ingress_address,
            ingress_port,
            "B1"
        };

        constexpr aegis::common::SequenceNumber
            ab_handshake_sequence{1};

        aegis::crypto::HopKey key_b1{};

        std::cout
            << aegis::common::project_name
            << " client "
            << aegis::common::project_version
            << '\n'
            << "A-B multi-domain handshake test\n"
            << "Logical relay: B1\n"
            << "Ingress: " << ingress_address
            << ":" << ingress_port << "\n"
            << "Circuit ID: "
            << circuit_id
            << '\n';

        if (!establish_hop(
                b1,
                circuit_id,
                ab_handshake_sequence,
                key_b1)) {

            std::cerr
                << "A-B multi-domain B1 handshake failed\n";

            return EXIT_FAILURE;
        }

        std::cout
            << "A-B multi-domain B1 handshake: PASS\n"
            << "Independent B1 hop key established through "
               "Router-A and Router-B\n";

        return EXIT_SUCCESS;
    }

    constexpr aegis::common::SequenceNumber
        handshake_sequence{1};

    constexpr aegis::common::SequenceNumber
        data_sequence{2};

    std::vector<RelayEndpoint> route{
        {"127.0.0.1", 7101, "A1"},
        {"127.0.0.1", 7102, "A2"},
        {"127.0.0.1", 7103, "A3"},
    };

    if (argc >= 4 && std::string_view{argv[1]} == "--route") {
        route.clear();
        try {
            const std::string id{argv[2]};
            std::size_t consumed{};
            const auto parsed_id = std::stoull(id, &consumed, 10);
            if (id.find_first_not_of("0123456789") != std::string::npos ||
                consumed != id.size() || parsed_id == 0) {
                throw std::invalid_argument{"invalid circuit ID"};
            }
            circuit_id = parsed_id;

            for (int index = 3; index < argc; ++index) {
                const std::string spec{argv[index]};
                const auto first = spec.find(',');
                const auto last = spec.rfind(',');
                if (first == std::string::npos || first == last ||
                    first == 0 || last <= first + 1 || last + 1 == spec.size() ||
                    spec.find(',', first + 1) != last) {
                    throw std::invalid_argument{"expected RELAY_ID,IPv4,PORT"};
                }

                const auto address = spec.substr(first + 1, last - first - 1);
                in_addr ipv4{};
                if (::inet_pton(AF_INET, address.c_str(), &ipv4) != 1) {
                    throw std::invalid_argument{"invalid relay IPv4 address"};
                }
                const auto port_text = spec.substr(last + 1);
                const auto port = std::stoi(port_text, &consumed, 10);
                if (port_text.find_first_not_of("0123456789") != std::string::npos ||
                    consumed != port_text.size() || port < 1 || port > 65535) {
                    throw std::invalid_argument{"invalid relay port"};
                }
                route.push_back({address, port, spec.substr(0, first)});
            }
        }
        catch (const std::exception& error) {
            std::cerr << "Invalid route: " << error.what() << '\n';
            return EXIT_FAILURE;
        }
    }
    else if (argc == 2 || argc == 3) {
        const std::string_view mode{argv[1]};

        if (mode == "--container") {
            route = {{"10.60.20.11", 7000, "A1"},
                     {"10.60.20.12", 7000, "A2"},
                     {"10.60.20.13", 7000, "A3"}};
        }
        else if (mode == "--router-test") {
            // Only A1 is reached through the keyless application router.
            route = {{"127.0.0.1", 7201, "A1"},
                     {"10.60.20.12", 7000, "A2"},
                     {"10.60.20.13", 7000, "A3"}};
        }
        else {
            std::cerr << "Usage: " << argv[0]
                      << " [--container|--router-test] [circuit-id]\n"
                      << "       " << argv[0]
                      << " --route CIRCUIT_ID RELAY_ID,IPv4,PORT...\n";
            return EXIT_FAILURE;
        }

        if (argc == 3) {
            try {
                const std::string value{argv[2]};
                std::size_t consumed{0};

                const unsigned long long parsed =
                    std::stoull(value, &consumed, 10);

                if (consumed != value.size() || parsed == 0) {
                    throw std::invalid_argument{
                        "invalid circuit ID"
                    };
                }

                circuit_id =
                    static_cast<aegis::common::CircuitId>(
                        parsed);
            }
            catch (const std::exception&) {
                std::cerr
                    << "Invalid circuit ID: "
                    << argv[2]
                    << '\n';

                return EXIT_FAILURE;
            }
        }
    }
    else if (argc != 1) {
        std::cerr
            << "Usage: "
            << argv[0]
            << " [--container|--router-test]\n";

        return EXIT_FAILURE;
    }

    std::cout
        << aegis::common::project_name
        << " client "
        << aegis::common::project_version
        << '\n'
        << (route.size() == 3 ? "Three-hop circuit: " : "Circuit: ");
    for (std::size_t index = 0; index < route.size(); ++index) {
        std::cout << (index == 0 ? "" : " -> ") << route[index].relay_id;
    }
    std::cout << "\nCircuit ID: " << circuit_id << '\n';


    // AEGIS_POLICY_GATE_15B1
    // Mandatory authorization before any normal-path relay handshake.
    // This is an interim client-side gate, not Controller enforcement.
    std::vector<std::string> policy_relay_ids;
    policy_relay_ids.reserve(route.size());

    for (const auto& endpoint : route) {
        policy_relay_ids.push_back(endpoint.relay_id);
    }

    const char* policy_socket = std::getenv("AEGIS_POLICY_SOCKET");

    if (policy_socket == nullptr || policy_socket[0] == '\0') {
        std::cerr
            << "Circuit denied: AEGIS_POLICY_SOCKET is not configured\n";
        return EXIT_FAILURE;
    }

    const aegis::control::ControllerPolicyClient policy{
        policy_socket
    };

    if (!policy.approve(policy_relay_ids)) {
        std::cerr
            << "Circuit denied: Policy did not approve the route\n";
        return EXIT_FAILURE;
    }

    std::cout << "Route authorized by Policy (AGP2)\n";

    std::vector<aegis::crypto::HopKey> keys(route.size());
    for (std::size_t index = 0; index < route.size(); ++index) {
        if (!establish_hop(route[index], circuit_id, handshake_sequence, keys[index])) {
            std::cerr << "Circuit establishment failed at " << route[index].relay_id << '\n';
            return EXIT_FAILURE;
        }
    }

    if (route.size() == 3) {
        std::cout << "Three independent hop keys established\n";
    }

    constexpr std::string_view test_message{
        "AEGISROUTE TEST MESSAGE 001"
    };

    const std::span<const std::uint8_t>
        message_bytes{
            reinterpret_cast<const std::uint8_t*>(
                test_message.data()
            ),
            test_message.size()
        };

    aegis::crypto::SerializedOnionLayer onion{};
    auto plaintext = message_bytes;
    for (std::size_t count = route.size(); count > 0; --count) {
        const auto index = count - 1;
        aegis::crypto::SerializedOnionLayer layer{};
        if (!build_onion_layer(keys[index], route[index].relay_id, circuit_id,
                              data_sequence, plaintext, layer)) {
            std::cerr << "Failed to construct onion layer for " << route[index].relay_id << '\n';
            return EXIT_FAILURE;
        }
        onion = std::move(layer);
        plaintext = onion;
    }

    std::cout << (route.size() == 3 ? "Three-layer onion constructed\n" : "Onion constructed\n")
              << "Application plaintext bytes: " << test_message.size()
              << "\nOuter onion payload bytes: " << onion.size()
              << "\nSending outer layer only to " << route.front().relay_id << '\n';

    if (!send_relay_data(route.front(), circuit_id, data_sequence, std::move(onion))) {
        std::cerr << "RELAY_DATA send failed\n";
        return EXIT_FAILURE;
    }
    std::cout << (route.size() == 3 ? "Three-hop encrypted RELAY_DATA sent\n"
                                   : "Encrypted RELAY_DATA sent\n");
    return EXIT_SUCCESS;
}
