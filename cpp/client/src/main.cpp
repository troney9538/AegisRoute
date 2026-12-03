#include "native_client_establishment.hpp"
#include "native_hybrid_client.hpp"
#include "native_credential_client_flow.hpp"
#include <aegis/protocol/recursive_extension.hpp>
#include <limits>
#include "native_extension_transport.hpp"
#include "native_admission_encoder.hpp"
#include <functional>
#include <aegis/protocol/circuit_extension.hpp>
#include "tcp_endpoint.hpp"

#include <aegis/crypto/hybrid_confirmation_v2.hpp>
#include <aegis/crypto/hybrid_signature.hpp>
#include <aegis/crypto/hybrid_transcript.hpp>
#include <aegis/protocol/circuit_create_v2.hpp>
#include <aegis/protocol/circuit_created_v2.hpp>
#include <aegis/protocol/constants.hpp>

#include <openssl/ssl.h>

#include <algorithm>
#include <csignal>
#include <memory>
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
    const std::size_t size,
    SSL* tls = nullptr)
{
    std::size_t total_received{0};

    while (total_received < size) {
        if (tls != nullptr) {
            std::size_t received{};
            if (SSL_read_ex(tls, data + total_received, size - total_received,
                            &received) != 1 || received == 0)
                return false;
            total_received += received;
            continue;
        }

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
    aegis::protocol::Cell& cell,
    SSL* tls = nullptr)
{
    using namespace aegis::protocol;

    std::array<std::uint8_t, header_size> header_bytes{};

    if (!receive_exact(
            socket_fd,
            header_bytes.data(),
            header_bytes.size(), tls)) {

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
                header.payload_length, tls)) {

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
std::string endpoint_text(std::string_view host, std::string_view port)
{
    if (host.find(':') != std::string_view::npos &&
        !host.starts_with('[')) {
        return "[" + std::string{host} + "]:" + std::string{port};
    }

    return std::string{host} + ":" + std::string{port};
}

[[nodiscard]]
bool connect_to_endpoint(
    const RelayEndpoint& endpoint,
    int& socket_fd)
{
    socket_fd = -1;
    aegis::relay::TcpEndpoint destination{};
    if (!aegis::relay::parse_tcp_endpoint(
            endpoint_text(endpoint.address, std::to_string(endpoint.port)),
            destination)) {
        std::cerr << "Invalid address for " << endpoint.relay_id << '\n';
        return false;
    }

    socket_fd = ::socket(destination.family, SOCK_STREAM, 0);
    if (socket_fd < 0) {
        std::cerr << "socket() failed for " << endpoint.relay_id
                  << ": " << std::strerror(errno) << '\n';
        return false;
    }

    if (::connect(socket_fd,
                  reinterpret_cast<const sockaddr*>(&destination.address),
                  destination.length) < 0) {
        std::cerr << "Connection to " << endpoint.relay_id
                  << " failed: " << std::strerror(errno) << '\n';
        ::close(socket_fd);
        socket_fd = -1;
        return false;
    }

    return true;
}

// Native admission wraps the original cryptographic
// handshake without modifying its transcript.
using NativeAdmissionEncoder = std::function<bool(
    const std::string&,
    aegis::common::CircuitId,
    std::span<const std::uint8_t>,
    std::vector<std::uint8_t>&)>;

template <typename ExchangeCell>
[[nodiscard]]
bool establish_hybrid_hop_with_transport(
    const std::string& relay_id,
    aegis::common::CircuitId circuit_id,
    aegis::common::SequenceNumber sequence,
    const char* trust_directory,
    const ExchangeCell& exchange_cell,
    aegis::crypto::HopKey& hop_key,
    const NativeAdmissionEncoder& native_admission = {})
{
    if (trust_directory == nullptr || *trust_directory == '\0' ||
        relay_id.empty() || relay_id.size() > 32 ||
        relay_id.find_first_not_of(
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
            != std::string::npos)
        return false;

    aegis::crypto::HybridPublicKeys trusted{};
    std::ifstream pin(
        std::string(trust_directory) + "/" + relay_id + ".pub",
        std::ios::binary);
    if (!pin.read(reinterpret_cast<char*>(trusted.ed25519.data()),
                  trusted.ed25519.size()) ||
        !pin.read(reinterpret_cast<char*>(trusted.ml_dsa_65.data()),
                  trusted.ml_dsa_65.size()))
        return false;

    char extra{};
    if (pin.get(extra) || !pin.eof() || pin.bad())
        return false;

    return aegis::client::establish_hybrid_hop_with_trusted_keys(
        relay_id, circuit_id, sequence, trusted,
        exchange_cell, hop_key, native_admission);
}

struct EdgeTls {
    std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> context{nullptr, SSL_CTX_free};
    const char* server_name = nullptr;

    bool configure()
    {
        const auto* ca = std::getenv("AEGIS_CLIENT_TLS_CA");
        const auto* cert = std::getenv("AEGIS_CLIENT_TLS_CERT");
        const auto* key = std::getenv("AEGIS_CLIENT_TLS_KEY");
        server_name = std::getenv("AEGIS_EDGE_TLS_NAME");
        if (!ca && !cert && !key && !server_name)
            return true;
        if (!ca || !cert || !key || !server_name || !*server_name)
            return false;

        context.reset(SSL_CTX_new(TLS_client_method()));
        if (!context ||
            SSL_CTX_set_min_proto_version(context.get(), TLS1_3_VERSION) != 1 ||
            SSL_CTX_load_verify_locations(context.get(), ca, nullptr) != 1 ||
            SSL_CTX_use_certificate_chain_file(context.get(), cert) != 1 ||
            SSL_CTX_use_PrivateKey_file(context.get(), key, SSL_FILETYPE_PEM) != 1 ||
            SSL_CTX_check_private_key(context.get()) != 1)
            return false;

        SSL_CTX_set_verify(context.get(), SSL_VERIFY_PEER, nullptr);
        std::signal(SIGPIPE, SIG_IGN);
        return true;
    }
};

[[nodiscard]]
bool exchange_direct_cell(
    const RelayEndpoint& endpoint,
    const aegis::protocol::Cell& request,
    aegis::protocol::Cell& reply,
    const EdgeTls& edge_tls = EdgeTls{})
{
    using namespace aegis::protocol;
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
    if (::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0 ||
        ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) != 0)
        return false;

    if (!edge_tls.context)
        return send_all(fd, wire.bytes.data(), wire.bytes.size()) &&
            receive_cell(fd, reply);

    std::unique_ptr<SSL, decltype(&SSL_free)> tls{
        SSL_new(edge_tls.context.get()), SSL_free};
    if (!tls || SSL_set_fd(tls.get(), fd) != 1 ||
        SSL_set_tlsext_host_name(tls.get(), edge_tls.server_name) != 1 ||
#if OPENSSL_VERSION_MAJOR >= 4
        SSL_set1_dnsname(tls.get(), edge_tls.server_name) != 1 ||
#else
        SSL_set1_host(tls.get(), edge_tls.server_name) != 1 ||
#endif
        SSL_connect(tls.get()) != 1) {
        std::cerr << "Edge TLS handshake or identity verification failed\n";
        return false;
    }

    std::size_t sent{};
    return SSL_write_ex(tls.get(), wire.bytes.data(), wire.bytes.size(), &sent) == 1 &&
        sent == wire.bytes.size() && receive_cell(fd, reply, tls.get());
}

[[nodiscard]]
bool establish_hybrid_hop(
    const RelayEndpoint& endpoint,
    aegis::common::CircuitId circuit_id,
    aegis::common::SequenceNumber sequence,
    const char* trust_directory,
    aegis::crypto::HopKey& hop_key,
    const EdgeTls& edge_tls = EdgeTls{})
{
    using namespace aegis::protocol;

    const auto exchange_cell = [&](const Cell& request, Cell& reply) {
        return exchange_direct_cell(endpoint, request, reply, edge_tls);
    };

    return establish_hybrid_hop_with_transport(
        endpoint.relay_id, circuit_id, sequence, trust_directory,
        exchange_cell, hop_key);
}

// Persistent extension state for one established hop.
// The owning circuit must retain this state until retirement.
struct RecursiveClientHop {
    std::string relay_id;
    aegis::common::CircuitId circuit_id{};
    const aegis::crypto::HopKey* key{};
    aegis::common::SequenceNumber sequence{};
};

template<typename ExchangeCell>
[[nodiscard]]
bool exchange_recursive_extension(
    std::span<RecursiveClientHop> hops,
    const std::string& target_id,
    const aegis::protocol::Cell& request,
    std::span<const std::uint8_t> grant,
    const ExchangeCell& exchange_entry,
    aegis::protocol::Cell& reply,
    bool require_grant = true)
{
    using namespace aegis::protocol;
    using namespace aegis::crypto;

    reply = {};

    // Current allocator supports three- and four-hop paths.
    // At most three established hops precede a new target.
    if (hops.empty() || hops.size() > 3 ||
        target_id.empty() ||
        (require_grant && grant.empty()) ||
        request.header.protocol_version !=
            hybrid_protocol_version ||
        request.header.circuit_id == 0 ||
        request.header.sequence_number == 0 ||
        (request.header.message_type !=
            MessageType::circuit_create &&
         request.header.message_type !=
            MessageType::circuit_confirm)) {

        return false;
    }

    for (const auto& hop : hops) {
        if (hop.key == nullptr ||
            hop.relay_id.empty() ||
            hop.relay_id == target_id ||
            hop.circuit_id == 0 ||
            hop.sequence ==
                std::numeric_limits<
                    aegis::common::SequenceNumber>::max()) {

            return false;
        }
    }

    for (std::size_t i = 0; i < hops.size(); ++i) {
        for (std::size_t j = i + 1; j < hops.size(); ++j) {
            if (hops[i].relay_id == hops[j].relay_id)
                return false;
        }
    }

    // Reserve every sequence before encryption.
    // Failed exchanges must never roll these counters back.
    for (auto& hop : hops)
        ++hop.sequence;

    SerializedCircuitExtension plaintext{};

    const HybridExtensionEnvelope frontier{
        target_id, request
    };

    const bool encoded = grant.empty()
        ? serialize_hybrid_extension(
            frontier,
            HybridExtensionKind::request,
            plaintext)
        : serialize_granted_extension_request(
            {frontier,
             std::vector<std::uint8_t>(
                 grant.begin(), grant.end())},
            plaintext);

    if (!encoded)
        return false;

    Cell nested{};

    // Encrypt from the frontier toward the entry.
    for (std::size_t i = hops.size(); i > 0; --i) {
        const auto& hop = hops[i - 1];

        if (i != hops.size()) {
            if (!serialize_recursive_extension(
                    {std::move(nested)},
                    RecursiveExtensionKind::request,
                    plaintext)) {

                return false;
            }
        }

        Cell outer{};

        outer.header.protocol_version =
            hybrid_protocol_version;

        outer.header.message_type =
            MessageType::circuit_extend;

        outer.header.circuit_id = hop.circuit_id;
        outer.header.sequence_number = hop.sequence;

        if (!seal_extension_layer(
                *hop.key,
                hybrid_protocol_version,
                hop.circuit_id,
                hop.sequence,
                hop.relay_id,
                ExtensionDirection::request,
                plaintext,
                outer.payload)) {

            return false;
        }

        // Validate actual serialized size before network I/O.
        const auto wire = serialize_cell(outer);

        if (!wire.success()) {
            std::cerr
                << "Recursive extension framing rejected: "
                << hop.relay_id
                << " payload bytes="
                << outer.payload.size()
                << '\n';

            return false;
        }

        nested = std::move(outer);
    }

    Cell response{};

    // Only the entry transport is contacted.
    if (!exchange_entry(nested, response))
        return false;

    // Authenticate replies from entry toward frontier.
    for (std::size_t i = 0; i < hops.size(); ++i) {
        const auto& hop = hops[i];

        if (response.header.protocol_version !=
                hybrid_protocol_version ||
            response.header.message_type !=
                MessageType::circuit_extended ||
            response.header.circuit_id !=
                hop.circuit_id ||
            response.header.sequence_number !=
                hop.sequence) {

            return false;
        }

        plaintext.clear();

        if (!open_extension_layer(
                *hop.key,
                hybrid_protocol_version,
                hop.circuit_id,
                hop.sequence,
                hop.relay_id,
                ExtensionDirection::reply,
                response.payload,
                plaintext)) {

            return false;
        }

        if (i + 1 < hops.size()) {
            RecursiveExtensionEnvelope decoded{};

            if (!deserialize_recursive_extension(
                    plaintext,
                    RecursiveExtensionKind::reply,
                    decoded)) {

                return false;
            }

            response = std::move(decoded.downstream);

        } else {
            HybridExtensionEnvelope decoded{};

            if (!deserialize_hybrid_extension(
                    plaintext,
                    HybridExtensionKind::reply,
                    decoded) ||
                decoded.relay_id != target_id) {

                return false;
            }

            response = std::move(decoded.handshake);
        }
    }

    const auto expected_type =
        request.header.message_type ==
            MessageType::circuit_create
        ? MessageType::circuit_created
        : MessageType::circuit_confirmed;

    if (response.header.protocol_version !=
            hybrid_protocol_version ||
        response.header.message_type != expected_type ||
        response.header.circuit_id !=
            request.header.circuit_id ||
        response.header.sequence_number !=
            request.header.sequence_number) {

        return false;
    }

    reply = std::move(response);

    return true;
}


// Establish a Controller-provided native route exclusively
// through its first relay. Admission encoders are supplied
// by the authenticated control-plane integration.
[[nodiscard]]
bool establish_native_client_circuit(
    const RelayEndpoint& entry,
    std::span<const aegis::client::NativeClientHopPlan> plan,
    std::span<const NativeAdmissionEncoder> admissions,
    const char* trust_directory,
    const EdgeTls& edge_tls,
    aegis::client::NativeClientEstablishedCircuit& circuit)
{
    using namespace aegis::crypto;
    using namespace aegis::protocol;
    using namespace aegis::client;

    if (!valid_native_client_plan(plan) ||
        admissions.size() != plan.size() ||
        trust_directory == nullptr ||
        *trust_directory == '\0' ||
        entry.relay_id != plan.front().relay_id) {
        return false;
    }

    for (const auto& admission : admissions) {
        if (!admission)
            return false;
    }

    const auto exchange_entry =
        [&](const Cell& request, Cell& reply) {
            return exchange_direct_cell(
                entry, request, reply, edge_tls);
        };

    return circuit.establish(
        plan,
        [&](std::span<const NativeClientHopPlan> route,
            std::vector<NativeDataHop>& established) {

            std::array<HopKey, 4> keys{};
            std::array<RecursiveClientHop, 4> recursive{};

            constexpr aegis::common::SequenceNumber
                handshake_sequence{1};

            for (std::size_t i = 0; i < route.size(); ++i) {
                const auto& hop = route[i];

                const auto transport =
                    [&](const Cell& request, Cell& reply) {

                        if (i == 0) {
                            return exchange_entry(
                                request, reply);
                        }

                        return exchange_recursive_extension(
                            std::span<RecursiveClientHop>(
                                recursive.data(), i),
                            hop.relay_id,
                            request,
                            hop.incoming_grant,
                            exchange_entry,
                            reply,
                            true);
                    };

                if (!establish_hybrid_hop_with_transport(
                        hop.relay_id,
                        hop.circuit_id,
                        handshake_sequence,
                        trust_directory,
                        transport,
                        keys[i],
                        admissions[i])) {

                    std::cerr
                        << "Native handshake failed at hop "
                        << i << '\n';

                    return false;
                }

                recursive[i] = RecursiveClientHop{
                    hop.relay_id,
                    hop.circuit_id,
                    &keys[i],
                    0
                };
            }

            established.reserve(route.size());

            for (std::size_t i = 0; i < route.size(); ++i) {
                NativeDataHop hop{};
                hop.relay_id = route[i].relay_id;
                hop.circuit_id = route[i].circuit_id;
                hop.key = std::move(keys[i]);

                established.push_back(std::move(hop));
            }

            return true;
        });
}

// Credentials and all expected identities/Trust must already have been
// authenticated by the Controller delivery/session integration.
// This operation uses only the entry transport; relay positions stay dynamic.
[[nodiscard]] bool establish_authenticated_native_client_circuit(
    const RelayEndpoint& entry,
    const aegis::control::NativeCredentialSet& credentials,
    std::string_view expected_session,
    std::string_view expected_initiator,
    const aegis::crypto::HybridPublicKeys& initiator_keys,
    aegis::control::ExtensionGrantDirection direction,
    std::span<const aegis::control::NativeRelayTrustContext> trusted,
    const aegis::control::NativeTerminalTrustContext& terminal_trust,
    const aegis::crypto::Ed25519PrivateKey& identity_ed,
    const aegis::crypto::MlDsa65PrivateKey& identity_pq,
    const char* trust_directory,
    aegis::client::NativeClientEstablishedCircuit& circuit)
{
    if (trusted.empty() ||
        entry.relay_id != trusted.front().relay_id ||
        trust_directory == nullptr || *trust_directory == '\0')
        return false;

    return aegis::client::establish_native_credential_flow(
        credentials, expected_session, expected_initiator,
        initiator_keys, direction, trusted, terminal_trust,
        identity_ed, identity_pq, circuit,
        [&](auto plan, auto admissions, auto& owned) {
            return establish_native_client_circuit(
                entry, plan, admissions, trust_directory,
                EdgeTls{}, owned);
        });
}

[[nodiscard]]
bool run_extension_test(
    const RelayEndpoint& entry,
    const RelayEndpoint& target,
    aegis::common::CircuitId circuit_id)
{
    using namespace aegis::crypto;
    using namespace aegis::protocol;

    const char* trust_directory = std::getenv("AEGIS_HYBRID_TRUST_DIR");
    if (trust_directory == nullptr || *trust_directory == '\0') {
        std::cerr << "--extend-test requires AEGIS_HYBRID_TRUST_DIR\n";
        return false;
    }

    EdgeTls edge_tls;
    if (!edge_tls.configure()) {
        std::cerr << "Invalid client Edge TLS configuration\n";
        return false;
    }

    std::vector<std::uint8_t> signed_grant{};
    if (const char* grant_path = std::getenv("AEGIS_EXTENSION_GRANT_FILE")) {
        std::ifstream file(grant_path, std::ios::binary);
        std::array<char, max_granted_extension_grant_size + 1> bytes{};
        if (!file) {
            std::cerr << "Cannot open extension grant file\n";
            return false;
        }

        file.read(bytes.data(), static_cast<std::streamsize>(bytes.size()));
        const auto count = file.gcount();
        if (!file.eof() || file.bad() || count <= 0 ||
            static_cast<std::size_t>(count) > max_granted_extension_grant_size) {
            std::cerr << "Invalid extension grant file size or read error\n";
            return false;
        }

        signed_grant.assign(bytes.begin(), bytes.begin() + count);
    }

    constexpr aegis::common::SequenceNumber handshake_sequence{1};
    HopKey entry_key{};
    if (!establish_hybrid_hop(
            entry, circuit_id, handshake_sequence, trust_directory, entry_key, edge_tls)) {
        std::cerr << "Entry handshake failed\n";
        return false;
    }

    using ExtensionTransport =
        aegis::client::NativeExtensionTransport<
            Cell, aegis::common::SequenceNumber>;

    RecursiveClientHop established_hops[] = {
        {entry.relay_id, circuit_id, &entry_key, 0}
    };

    ExtensionTransport extension_transport(
        signed_grant,
        [&](const Cell& request,
            Cell& reply,
            aegis::common::SequenceNumber sequence,
            std::span<const std::uint8_t> grant) {

            if (established_hops[0].sequence !=
                    sequence - 1) {
                return false;
            }

            const auto exchange_entry =
                [&](const Cell& outer, Cell& response) {
                    return exchange_direct_cell(
                        entry, outer, response, edge_tls);
                };

            return exchange_recursive_extension(
                established_hops,
                target.relay_id,
                request,
                grant,
                exchange_entry,
                reply,
                false);
        },
        false); // Existing legacy extension experiment only.

    const auto through_entry =
        [&](const Cell& request, Cell& reply) {
            return extension_transport.exchange(
                request, reply);
        };

    HopKey target_key{};
    if (!establish_hybrid_hop_with_transport(
            target.relay_id, circuit_id, handshake_sequence, trust_directory,
            through_entry, target_key)) {
        std::cerr << "Downstream handshake through entry failed\n";
        return false;
    }

    std::cout << "Extension test passed: " << entry.relay_id
              << " -> " << target.relay_id << '\n';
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
            aegis::relay::TcpEndpoint parsed{};
            if (!aegis::relay::parse_tcp_endpoint(endpoint, parsed)) {
                std::cerr << "Invalid ingress endpoint. Use IPv4:PORT or [IPv6]:PORT\n";
                return EXIT_FAILURE;
            }

            const auto separator = endpoint.rfind(':');
            ingress_address = endpoint.substr(0, separator);
            if (ingress_address.starts_with('[')) {
                ingress_address = ingress_address.substr(1, ingress_address.size() - 2);
            }
            ingress_port = std::stoi(endpoint.substr(separator + 1));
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

    const bool extension_test =
        argc >= 2 && std::string_view{argv[1]} == "--extend-test";
    if (extension_test || (argc >= 4 && std::string_view{argv[1]} == "--route")) {
        if (extension_test && argc != 5) {
            std::cerr << "Usage: --extend-test CIRCUIT_ID RELAY_ID,IP,PORT RELAY_ID,IP,PORT\n";
            return EXIT_FAILURE;
        }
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
                    throw std::invalid_argument{"expected RELAY_ID,IP,PORT"};
                }

                const auto address = spec.substr(first + 1, last - first - 1);
                const auto port_text = spec.substr(last + 1);
                aegis::relay::TcpEndpoint parsed{};
                if (!aegis::relay::parse_tcp_endpoint(
                        endpoint_text(address, port_text), parsed)) {
                    throw std::invalid_argument{"invalid relay address or port"};
                }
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
                      << " --route CIRCUIT_ID RELAY_ID,IP,PORT...\n";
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


    if (extension_test) {
        if (route[0].relay_id == route[1].relay_id) {
            std::cerr << "Extension test requires two distinct relay IDs\n";
            return EXIT_FAILURE;
        }
        return run_extension_test(route[0], route[1], circuit_id)
            ? EXIT_SUCCESS : EXIT_FAILURE;
    }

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
