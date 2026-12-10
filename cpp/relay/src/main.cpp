#include <aegis/protocol/encrypted_retirement.hpp>
#include <aegis/control/native_session_admission.hpp>
#include <aegis/protocol/recursive_extension.hpp>
#include <aegis/control/native_boundary_hybrid_exchange.hpp>
#include <aegis/control/native_boundary_relay_driver.hpp>
#include <arpa/inet.h>
#include "native_runtime.hpp"
#include "native_trust_receiver.hpp"
#include "native_trust_runtime.hpp"
#include <functional>
#include <chrono>

#include <fstream>
#include <ctime>
#include <aegis/control/extension_grant_v1.hpp>
#include <aegis/protocol/circuit_extension.hpp>
#include "circuit_retirement.hpp"
#include "circuit_state.hpp"
#include "hybrid_create_v2.hpp"
#include <aegis/control/relay_probe_message_v1.hpp>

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

struct ExtensionGrantFixture
{
    aegis::control::ExtensionGrantV1 binding{};
    aegis::crypto::HybridPublicKeys issuer_keys{};
};

struct RelayConfig
{
    int listen_port{default_port};
    bool listen_ipv6{false};
    bool listen_dual_stack{false};
    std::string relay_id{default_relay_id};
    std::string next_hop_address{};
    int next_hop_port{0};
    std::string next_hop_id{};
    std::optional<ExtensionGrantFixture> extension_grant_fixture{};

    [[nodiscard]] bool has_next_hop() const noexcept
    {
        return !next_hop_address.empty();
    }
};

bool configure_extension_grant_fixture(RelayConfig& config)
{
    const char* binding_path = std::getenv("AEGIS_EXTENSION_LAB_BINDING");
    const char* issuer_path = std::getenv("AEGIS_EXTENSION_LAB_ISSUER_PIN");
    if (binding_path == nullptr && issuer_path == nullptr) {
        return true;
    }
    if (binding_path == nullptr || issuer_path == nullptr ||
        binding_path[0] != '/' || issuer_path[0] != '/' ||
        !config.has_next_hop() || config.next_hop_id.empty()) {
        return false;
    }

    using namespace aegis::control;
    ExtensionGrantFixture fixture{};
    std::array<std::uint8_t, max_extension_grant_body_size + 1> bytes{};
    std::ifstream binding_file(binding_path, std::ios::binary);
    binding_file.read(reinterpret_cast<char*>(bytes.data()), bytes.size());
    const auto count = binding_file.gcount();
    if (!binding_file.eof() || binding_file.bad() || count <= 0 ||
        static_cast<std::size_t>(count) >= bytes.size() ||
        !decode_extension_grant_v1(
            std::span{bytes}.first(static_cast<std::size_t>(count)), fixture.binding) ||
        fixture.binding.relay_id != config.relay_id ||
        fixture.binding.next_relay_id != config.next_hop_id) {
        return false;
    }

    std::ifstream pin(issuer_path, std::ios::binary);
    auto& keys = fixture.issuer_keys;
    char extra{};
    if (!pin.read(reinterpret_cast<char*>(keys.ed25519.data()), keys.ed25519.size()) ||
        !pin.read(reinterpret_cast<char*>(keys.ml_dsa_65.data()), keys.ml_dsa_65.size()) ||
        pin.get(extra) || !pin.eof() || pin.bad()) {
        return false;
    }

    config.extension_grant_fixture = std::move(fixture);
    return true;
}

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

        if (argument == "--next-hop-id") {
            if (index + 1 >= argc || !config.next_hop_id.empty()) {
                std::cerr << "--next-hop-id requires exactly one relay ID\n";
                std::exit(EXIT_FAILURE);
            }

            const std::string_view id{argv[++index]};
            if (id.empty() || id.size() > 32 ||
                id.find_first_not_of(
                    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
                    != std::string_view::npos) {
                std::cerr << "Invalid next-hop relay ID\n";
                std::exit(EXIT_FAILURE);
            }

            config.next_hop_id = id;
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

    if (!config.next_hop_id.empty() &&
        (!config.has_next_hop() || config.next_hop_id == config.relay_id)) {
        std::cerr << "--next-hop-id requires --next-hop and a distinct relay ID\n";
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

bool read_wire_cell(
    int connection_fd,
    std::vector<std::uint8_t>& wire_cell,
    aegis::protocol::Cell& cell);

struct DownstreamReply
{
    aegis::protocol::CellHeader expected{};
    std::vector<std::uint8_t> wire{};
};

bool forward_cell(
    const RelayConfig& config,
    const std::vector<std::uint8_t>& wire_cell,
    DownstreamReply* reply = nullptr,
    bool wait_for_native_dispatch = false)
{
    if (!config.has_next_hop()) {
        return reply == nullptr;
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

    int connection_error = 0;
    if (!aegis::relay::connect_with_timeout(
            forward_fd,
            destination,
            endpoint.length,
            3000, &connection_error)) {

        std::cerr
            << "Forwarding failed: cannot connect to "
            << config.next_hop_address
            << ':'
            << config.next_hop_port
            << " errno=" << connection_error
            << " (" << std::strerror(connection_error) << ")"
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

    if (reply != nullptr) {
        aegis::protocol::Cell received{};
        std::vector<std::uint8_t> response_wire{};
        const auto& expected = reply->expected;

        if (!read_wire_cell(forward_fd, response_wire, received) ||
            received.header.protocol_version != expected.protocol_version ||
            received.header.message_type != expected.message_type ||
            received.header.circuit_id != expected.circuit_id ||
            received.header.sequence_number != expected.sequence_number) {
            std::cerr << "Forwarding failed: invalid downstream reply\n";
            ::close(forward_fd);
            return false;
        }

        reply->wire = std::move(response_wire);
    }
    else if (wait_for_native_dispatch) {
        // A native data cell must finish downstream dispatch before
        // the upstream connection closes and retirement can follow.
        if (::shutdown(forward_fd, SHUT_WR) != 0) {
            std::cerr << "Native data forwarding: half-close failed\n";
            ::close(forward_fd);
            return false;
        }

        std::uint8_t unexpected{};
        ssize_t received = 0;
        do {
            received = ::recv(forward_fd, &unexpected, sizeof(unexpected), 0);
        } while (received < 0 && errno == EINTR);

        if (received != 0) {
            std::cerr << "Native data forwarding: downstream close not observed\n";
            ::close(forward_fd);
            return false;
        }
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

bool read_wire_cell(
    const int connection_fd,
    std::vector<std::uint8_t>& wire_cell,
    aegis::protocol::Cell& cell)
{
    using namespace aegis::protocol;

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

    wire_cell.clear();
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

    const CellParseResult parse_result =
        deserialize_cell(wire_cell, cell);

    if (!parse_result.success()) {
        std::cerr
            << "Connection rejected: cell parsing failed\n";

        return false;
    }

    return true;
}


struct NativeResolvedAdmission {
    aegis::control::NativeRelayTrustContext relay_trust{};
    std::string initiator_id{};
    aegis::crypto::HybridPublicKeys initiator_keys{};
};

// The resolver must use independently authenticated Trust
// state. The supplied identity is only a lookup selector.
using NativeTrustResolver = std::function<
    std::optional<NativeResolvedAdmission>(
        std::string_view)>;


using NativeBoundaryResolver = std::function<
    std::optional<aegis::control::NativeTerminalTrustContext>(
        aegis::control::ExtensionGrantDirection,
        aegis::control::NativeBoundaryAddressFamily)>;

using NativeAuthenticatedBoundaryResolver = std::function<
    std::optional<aegis::control::NativeResolvedBoundaryCredential>(
        aegis::control::ExtensionGrantDirection,
        aegis::control::NativeBoundaryAddressFamily)>;

[[nodiscard]] std::uint64_t native_boundary_wall_clock()
{
    const auto seconds =
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now()
                .time_since_epoch()).count();

    return seconds > 0
        ? static_cast<std::uint64_t>(seconds)
        : 0;
}

[[nodiscard]] int connect_native_boundary_endpoint(
    const aegis::control::NativeTerminalBinding& binding)
{
    const auto family =
        aegis::control::native_boundary_address_family(
            binding.boundary_address);

    if ((family != AF_INET && family != AF_INET6) ||
        binding.boundary_port == 0) {
        return -1;
    }

    sockaddr_storage address{};
    socklen_t length{};

    if (family == AF_INET) {
        auto* endpoint =
            reinterpret_cast<sockaddr_in*>(&address);

        endpoint->sin_family = AF_INET;
        endpoint->sin_port = htons(binding.boundary_port);

        if (::inet_pton(
                AF_INET,
                binding.boundary_address.c_str(),
                &endpoint->sin_addr) != 1) {
            return -1;
        }

        length = sizeof(*endpoint);

    } else {
        auto* endpoint =
            reinterpret_cast<sockaddr_in6*>(&address);

        endpoint->sin6_family = AF_INET6;
        endpoint->sin6_port = htons(binding.boundary_port);

        if (::inet_pton(
                AF_INET6,
                binding.boundary_address.c_str(),
                &endpoint->sin6_addr) != 1) {
            return -1;
        }

        length = sizeof(*endpoint);
    }

    const int fd =
        ::socket(family, SOCK_STREAM | SOCK_CLOEXEC, 0);

    if (fd < 0)
        return -1;

    if (!aegis::relay::connect_with_timeout(
            fd,
            reinterpret_cast<const sockaddr*>(&address),
            length,
            1500)) {
        ::close(fd);
        return -1;
    }

    return fd;
}

[[nodiscard]]
std::unique_ptr<aegis::control::NativeBoundarySession>
establish_native_terminal_session(
    const aegis::control::SignedNativeTerminalAuthorization&
        authorization,
    const std::string& initiator_id,
    const aegis::crypto::HybridPublicKeys& initiator_keys,
    const NativeTrustResolver& resolve_initiator,
    const NativeAuthenticatedBoundaryResolver& resolve_boundary,
    const aegis::crypto::Ed25519PrivateKey& relay_ed25519,
    const aegis::crypto::MlDsa65PrivateKey& relay_ml_dsa)
{
    using namespace aegis::control;
    using Clock = std::chrono::steady_clock;

    try {
        if (!resolve_boundary || !resolve_initiator)
            return nullptr;

        const auto& binding = authorization.binding;

        const auto address_family =
            native_boundary_address_family(
                binding.boundary_address);

        if (address_family != AF_INET &&
            address_family != AF_INET6) {
            return nullptr;
        }

        const auto family = address_family == AF_INET
            ? NativeBoundaryAddressFamily::ipv4
            : NativeBoundaryAddressFamily::ipv6;

        const auto resolved =
            resolve_boundary(binding.direction, family);

        if (!resolved)
            return nullptr;

        NativeBoundaryRelayHandshakeParameters parameters{};

        parameters.authorization = authorization;
        parameters.trusted = resolved->terminal_trust;
        parameters.circuit_id = binding.circuit_id;
        parameters.direction = binding.direction;
        parameters.boundary_keys = resolved->identity_keys;

        // Capture authorization and resolver state by value.
        // Never capture a borrowed CircuitState pointer.

        const auto authorized = [
            authorization,
            initiator_id,
            initiator_keys,
            resolve_initiator,
            resolve_boundary,
            family,
            expected_keys = resolved->identity_keys
        ]() -> bool {
            try {
                const auto& b = authorization.binding;

                const auto initiator =
                    resolve_initiator(initiator_id);

                const auto boundary =
                    resolve_boundary(b.direction, family);

                const auto now =
                    native_boundary_wall_clock();

                if (!initiator || !boundary ||
                    now == 0 ||
                    now >= boundary->expires_at ||
                    initiator->initiator_id != initiator_id ||
                    initiator->initiator_keys.ed25519 !=
                        initiator_keys.ed25519 ||
                    initiator->initiator_keys.ml_dsa_65 !=
                        initiator_keys.ml_dsa_65 ||
                    boundary->identity_keys.ed25519 !=
                        expected_keys.ed25519 ||
                    boundary->identity_keys.ml_dsa_65 !=
                        expected_keys.ml_dsa_65) {
                    return false;
                }

                const auto& relay =
                    boundary->terminal_trust.relay;

                const auto& owner =
                    initiator->relay_trust;

                if (relay.relay_id != owner.relay_id ||
                    relay.relay_instance_id !=
                        owner.relay_instance_id ||
                    relay.inventory_generation !=
                        owner.inventory_generation ||
                    relay.issuer_key_id != owner.issuer_key_id ||
                    relay.allocation_issuer_keys.ed25519 !=
                        owner.allocation_issuer_keys.ed25519 ||
                    relay.allocation_issuer_keys.ml_dsa_65 !=
                        owner.allocation_issuer_keys.ml_dsa_65 ||
                    relay.grant_issuer_keys.ed25519 !=
                        owner.grant_issuer_keys.ed25519 ||
                    relay.grant_issuer_keys.ml_dsa_65 !=
                        owner.grant_issuer_keys.ml_dsa_65) {
                    return false;
                }

                return verify_native_terminal_authorization(
                    authorization,
                    boundary->terminal_trust,
                    b.circuit_id,
                    b.direction,
                    now);

            } catch (...) {
                return false;
            }
        };

        if (!authorized())
            return nullptr;

        const auto deadline =
            Clock::now() + std::chrono::seconds(60);

        const int fd =
            connect_native_boundary_endpoint(binding);

        if (fd < 0)
            return nullptr;

        NativeBoundaryRelayDriver driver(fd);
        NativeBoundaryRelayHybridExchange exchange{};

        return driver.establish(
            parameters,

            [&](const NativeBoundaryChallenge& challenge,
                std::vector<std::uint8_t>& hello) {
                return exchange.begin(challenge, hello);
            },

            [&](const NativeBoundaryChallenge& challenge,
                std::span<const std::uint8_t> sent,
                std::span<const std::uint8_t> received,
                NativeBoundaryRelayExchange& output) {
                return exchange.finish(
                    parameters,
                    challenge,
                    sent,
                    received,
                    relay_ed25519,
                    relay_ml_dsa,
                    native_boundary_wall_clock(),
                    output);
            },

            native_boundary_wall_clock,
            deadline,
            authorized);

    } catch (...) {
        return nullptr;
    }
}



[[nodiscard]] bool revalidate_native_terminal(
    const aegis::control::SignedNativeTerminalAuthorization&
        authorization,
    const NativeBoundaryResolver& resolve_boundary,
    aegis::common::CircuitId circuit_id)
{
    using namespace aegis::control;

    if (!resolve_boundary)
        return false;

    const auto& binding = authorization.binding;

    const auto family =
        native_boundary_address_family(
            binding.boundary_address);

    if (family != AF_INET && family != AF_INET6)
        return false;

    const auto trusted = resolve_boundary(
        binding.direction,
        family == AF_INET
            ? NativeBoundaryAddressFamily::ipv4
            : NativeBoundaryAddressFamily::ipv6);

    const auto seconds =
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now()
                .time_since_epoch()).count();

    return trusted &&
        seconds > 0 &&
        verify_native_terminal_authorization(
            authorization,
            *trusted,
            circuit_id,
            binding.direction,
            static_cast<std::uint64_t>(seconds));
}

[[nodiscard]] bool admit_native_terminal_create(
    aegis::relay::NativeRuntime& runtime,
    const NativeTrustResolver& resolve,
    const NativeBoundaryResolver& resolve_boundary,
    const aegis::protocol::Cell& cell,
    const aegis::control::NativeTerminalAdmission& selector,
    aegis::control::NativeTerminalAdmission& admitted)
{
    using namespace aegis::control;

    if (!runtime.enabled() ||
        !resolve ||
        !resolve_boundary ||
        cell.header.protocol_version !=
            aegis::protocol::hybrid_protocol_version ||
        cell.header.message_type !=
            aegis::protocol::MessageType::circuit_create ||
        cell.header.circuit_id == 0) {
        return false;
    }

    const auto& binding = selector.authorization.binding;

    if (selector.ownership.initiator_id == "aegisroute-destination" &&
        binding.direction != aegis::control::ExtensionGrantDirection::return_path) {
        return false;
    }

    const auto initiator =
        resolve(selector.ownership.initiator_id);

    if (!initiator ||
        initiator->initiator_id !=
            selector.ownership.initiator_id) {
        return false;
    }

    const auto family =
        native_boundary_address_family(
            binding.boundary_address);

    if (family != AF_INET && family != AF_INET6)
        return false;

    const auto trusted = resolve_boundary(
        binding.direction,
        family == AF_INET
            ? NativeBoundaryAddressFamily::ipv4
            : NativeBoundaryAddressFamily::ipv6);

    if (!trusted ||
        trusted->relay.relay_id !=
            initiator->relay_trust.relay_id ||
        trusted->relay.relay_instance_id !=
            initiator->relay_trust.relay_instance_id ||
        trusted->relay.inventory_generation !=
            initiator->relay_trust.inventory_generation ||
        trusted->relay.issuer_key_id !=
            initiator->relay_trust.issuer_key_id ||
        trusted->relay.allocation_issuer_keys.ed25519 !=
            initiator->relay_trust.allocation_issuer_keys.ed25519 ||
        trusted->relay.allocation_issuer_keys.ml_dsa_65 !=
            initiator->relay_trust.allocation_issuer_keys.ml_dsa_65) {
        return false;
    }

    aegis::protocol::CircuitCreateV2Payload parsed{};

    if (!aegis::protocol::deserialize_circuit_create_v2(
            selector.handshake.request, parsed)) {
        return false;
    }

    const auto seconds =
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now()
                .time_since_epoch()).count();

    if (seconds <= 0)
        return false;

    return runtime.admit_terminal_envelope(
        cell.header.circuit_id,
        binding.direction,
        *trusted,
        initiator->initiator_id,
        initiator->initiator_keys,
        cell.payload,
        static_cast<std::uint64_t>(seconds),
        admitted);
}

[[nodiscard]] bool admit_native_create(
    aegis::relay::NativeRuntime& runtime,
    const NativeTrustResolver& resolve,
    const aegis::protocol::Cell& cell,
    std::vector<std::uint8_t>& request)
{
    using namespace aegis::control;

    if (!runtime.enabled() ||
        !resolve ||
        cell.header.protocol_version !=
            aegis::protocol::hybrid_protocol_version ||
        cell.header.message_type !=
            aegis::protocol::MessageType::circuit_create ||
        cell.header.circuit_id == 0) {
        return false;
    }

    NativeAdmissionEnvelope envelope{};
    NativeInitiatorBinding selector{};

    if (!decode_native_admission(
            cell.payload, envelope) ||
        !decode_native_initiator_wire(
            envelope.initiator, selector)) {
        return false;
    }

    // Never use selector.initiator_keys as trusted keys.
    const auto trusted = resolve(selector.initiator_id);

    if (!trusted ||
        trusted->initiator_id != selector.initiator_id) {
        return false;
    }

    const auto seconds =
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now()
                .time_since_epoch()).count();

    if (seconds <= 0)
        return false;

    // Reject malformed handshake requests before consuming
    // the persistent circuit replay identifier.
    NativeHandshakeEnvelope handshake{};
    aegis::protocol::CircuitCreateV2Payload parsed{};

    if (!decode_native_handshake(
            envelope.handshake, handshake) ||
        !aegis::protocol::deserialize_circuit_create_v2(
            handshake.request, parsed)) {
        return false;
    }

    return runtime.admit_native_envelope(
        cell.header.circuit_id,
        trusted->relay_trust,
        trusted->initiator_id,
        trusted->initiator_keys,
        cell.payload,
        static_cast<std::uint64_t>(seconds),
        request).has_value();
}

bool process_connection(
    const int connection_fd,
    const sockaddr_storage& peer_address,
    const RelayConfig& config,
    aegis::relay::CircuitStateTable& circuits,
    const RelaySigningKeys* signing_keys,
    std::string_view probe_instance_id,
    aegis::relay::NativeRuntime* native_runtime,
    const NativeTrustResolver& native_resolver,
    const NativeBoundaryResolver& native_boundary_resolver,
    const NativeAuthenticatedBoundaryResolver& native_authenticated_boundary_resolver)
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

    std::vector<std::uint8_t> wire_cell{};
    Cell cell{};
    if (!read_wire_cell(connection_fd, wire_cell, cell)) {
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

    if (cell.header.message_type == MessageType::heartbeat) {
        using namespace aegis::control;

        RelayProbeNonceV1 nonce{};
        if (signing_keys == nullptr || probe_instance_id.empty() ||
            cell.header.protocol_version != version || cell.header.flags != 0 ||
            cell.header.circuit_id != 0 || cell.header.sequence_number != 0 ||
            cell.payload.size() != nonce.size()) {
            return false;
        }
        std::copy(cell.payload.begin(), cell.payload.end(), nonce.begin());

        std::vector<std::uint8_t> message{};
        aegis::crypto::HybridSignature signature{};
        if (!encode_relay_probe_message_v1(
                config.relay_id, probe_instance_id, nonce, message) ||
            !aegis::crypto::hybrid_sign(
                signing_keys->ed25519, signing_keys->ml_dsa, message, signature)) {
            return false;
        }

        Cell reply{};
        reply.header.message_type = MessageType::heartbeat;
        reply.payload.insert(reply.payload.end(),
                             signature.ed25519.begin(), signature.ed25519.end());
        reply.payload.insert(reply.payload.end(),
                             signature.ml_dsa_65.begin(), signature.ml_dsa_65.end());
        const auto wire = serialize_cell(reply);
        return wire.success() &&
            send_all(connection_fd, wire.bytes.data(), wire.bytes.size());
    }


    const bool native_mode =
        native_runtime != nullptr &&
        native_runtime->enabled();

    // Native operations require authenticated circuit state.
    // Data and retirement payloads are authenticated by their handlers.
    // Unsupported operations must never reach legacy handlers.
    if (native_mode) {
        if (cell.header.protocol_version !=
                hybrid_protocol_version ||
            cell.header.circuit_id == 0) {
            return false;
        }

        switch (cell.header.message_type) {
        case MessageType::circuit_create:
            break;

        case MessageType::circuit_confirm: {
            const auto* retained =
                circuits.find(cell.header.circuit_id);

            if ((!retained ||
                 !retained->is_native_terminal()) &&
                !native_runtime->has_authenticated_admission(
                    cell.header.circuit_id)) {
                std::cerr
                    << "Native confirmation rejected: "
                    << "no authenticated admission\n";
                return false;
            }
            break;
        }
        case MessageType::circuit_extend:
            if (!native_runtime->has_authenticated_admission(
                    cell.header.circuit_id)) {
                std::cerr
                    << "Native extension rejected: "
                    << "no authenticated admission\n";
                return false;
            }
            break;

        case MessageType::relay_data:
        case MessageType::circuit_retire: {
            const auto* retained =
                circuits.find(cell.header.circuit_id);

            if (retained == nullptr ||
                !retained->established ||
                retained->handshake_state !=
                    aegis::relay::HandshakeState::established ||
                (!retained->is_native_terminal() &&
                 !native_runtime->has_authenticated_admission(
                     cell.header.circuit_id))) {
                return false;
            }

            const auto trusted =
                native_resolver
                    ? native_resolver(retained->native_initiator_id)
                    : std::nullopt;

            if (!trusted ||
                !retained->matches_native_initiator(
                    trusted->initiator_id,
                    trusted->initiator_keys)) {
                return false;
            }

            // Handler still authenticates the encrypted payload
            // and enforces the circuit's replay sequence.
            break;
        }

        default:
            return false;
        }
    }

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


        std::array<std::uint8_t, 32> session_reference{};
        Cell admission_cell = cell;

        // Session authorization precedes durable replay admission.
        // No raw native-admission fallback is allowed here.
        if (native_mode) {
            using namespace aegis::control;
            NativeSessionAdmission wrapped{};
            NativeSessionPayloadInfo selected{};
            std::array<std::uint8_t, 32> selected_digest{};

            if (!decode_native_session_admission(cell.payload, wrapped) ||
                !inspect_native_session_payload(
                    wrapped.inner, selected, selected_digest) ||
                !native_resolver)
                return false;

            const auto trusted = native_resolver(selected.initiator_id);
            const auto now = std::time(nullptr);
            std::vector<std::uint8_t> inner_admission{};
            if (!trusted || now <= 0 ||
                trusted->initiator_id != selected.initiator_id ||
                trusted->initiator_keys.ed25519 !=
                    selected.initiator_keys.ed25519 ||
                trusted->initiator_keys.ml_dsa_65 !=
                    selected.initiator_keys.ml_dsa_65 ||
                !verify_native_session_admission(
                    cell.payload, trusted->relay_trust, circuit_id,
                    static_cast<std::uint64_t>(now),
                    inner_admission, session_reference))
                return false;

            admission_cell.payload = std::move(inner_admission);
        }

        std::vector<std::uint8_t> admitted_request{};

        std::optional<
            aegis::control::NativeTerminalAdmission>
            terminal_admission{};

        if (native_mode) {
            aegis::control::NativeTerminalAdmission selector{};

            if (aegis::control::decode_native_terminal_admission(
                    admission_cell.payload, selector)) {
                aegis::control::NativeTerminalAdmission admitted{};

                if (!admit_native_terminal_create(
                        *native_runtime,
                        native_resolver,
                        native_boundary_resolver,
                        admission_cell,
                        selector,
                        admitted)) {
                    return false;
                }

                admitted_request = admitted.handshake.request;
                terminal_admission = std::move(admitted);
            } else if (!admit_native_create(
                           *native_runtime,
                           native_resolver,
                           admission_cell,
                           admitted_request)) {
                std::cerr
                    << "Native circuit admission rejected\n";
                return false;
            }
        }

        const auto& create_payload =
            native_mode ? admitted_request : admission_cell.payload;

        CircuitCreateV2Payload request{};
        CircuitCreatedV2Payload reply{};
        aegis::relay::CircuitState pending{};
        if (!deserialize_circuit_create_v2(create_payload, request) ||
            !aegis::relay::prepare_hybrid_create_v2(
                request, circuit_id, cell.header.sequence_number,
                config.relay_id, signing_keys->ed25519, signing_keys->ml_dsa,
                pending, reply)) {
            return false;
        }

        pending.native_session_reference = session_reference;

        if (native_mode && terminal_admission) {
            const auto trusted = native_resolver(
                terminal_admission->ownership.initiator_id);

            if (!trusted ||
                trusted->initiator_id !=
                    terminal_admission->ownership.initiator_id ||
                trusted->initiator_keys.ed25519 !=
                    terminal_admission->ownership.initiator_keys.ed25519 ||
                trusted->initiator_keys.ml_dsa_65 !=
                    terminal_admission->ownership.initiator_keys.ml_dsa_65 ||
                !revalidate_native_terminal(
                    terminal_admission->authorization,
                    native_boundary_resolver,
                    circuit_id)) {
                return false;
            }

            pending.native_initiator_id =
                trusted->initiator_id;

            pending.native_initiator_keys =
                trusted->initiator_keys;

            pending.native_terminal_authorization =
                std::move(terminal_admission->authorization);
        } else if (native_mode) {
            aegis::control::NativeAdmissionEnvelope envelope{};
            aegis::control::NativeInitiatorBinding initiator{};

            if (!aegis::control::decode_native_admission(
                    admission_cell.payload, envelope) ||
                !aegis::control::decode_native_initiator_wire(
                    envelope.initiator, initiator)) {
                (void)native_runtime->retire_allocation(circuit_id);
                return false;
            }

            const auto trusted =
                native_resolver(initiator.initiator_id);

            if (!trusted ||
                trusted->initiator_id != initiator.initiator_id ||
                trusted->initiator_keys.ed25519 !=
                    initiator.initiator_keys.ed25519 ||
                trusted->initiator_keys.ml_dsa_65 !=
                    initiator.initiator_keys.ml_dsa_65) {
                (void)native_runtime->retire_allocation(circuit_id);
                return false;
            }

            pending.native_initiator_id =
                trusted->initiator_id;

            pending.native_initiator_keys =
                trusted->initiator_keys;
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

        if (native_mode) {
            const auto trusted =
                native_resolver(circuit->native_initiator_id);

            if (!trusted ||
                !circuit->matches_native_initiator(
                    trusted->initiator_id,
                    trusted->initiator_keys)) {
                (void)native_runtime->retire_allocation(circuit_id);
                (void)circuits.erase(circuit_id);

                std::cerr
                    << "Native confirmation rejected: "
                    << "initiator credential unavailable or changed\n";

                return false;
            }
        }

        if (native_mode &&
            circuit->is_native_terminal() &&
            !revalidate_native_terminal(
                *circuit->native_terminal_authorization,
                native_boundary_resolver,
                circuit_id)) {
            (void)circuits.erase(circuit_id);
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

        if (!wire.success()) {
            (void)circuits.erase(circuit_id);
            return false;
        }

        std::unique_ptr<aegis::control::NativeBoundarySession>
            terminal_session{};

        if (native_mode && circuit->is_native_terminal()) {

            if (signing_keys == nullptr ||
                !circuit->native_initiator_keys ||
                circuit->native_initiator_id.empty() ||
                !circuit->native_terminal_authorization) {

                (void)circuits.erase(circuit_id);

                std::cerr
                    << "AEGIS_EVENT=NATIVE_BOUNDARY_CONNECT "
                    << "CIRCUIT_ID=" << circuit_id
                    << " RESULT=MISSING_CREDENTIALS\n";

                return false;
            }

            terminal_session =
                establish_native_terminal_session(
                    *circuit->native_terminal_authorization,
                    circuit->native_initiator_id,
                    *circuit->native_initiator_keys,
                    native_resolver,
                    native_authenticated_boundary_resolver,
                    signing_keys->ed25519,
                    signing_keys->ml_dsa);

            if (!terminal_session ||
                PendingHybridConfirmation::Clock::now() >=
                    pending.expires_at) {

                (void)circuits.erase(circuit_id);

                std::cerr
                    << "AEGIS_EVENT=NATIVE_BOUNDARY_CONNECT "
                    << "CIRCUIT_ID=" << circuit_id
                    << " RESULT=FAILED\n";

                return false;
            }
        }

        if (!circuit->transition_handshake(
                HandshakeState::established)) {
            (void)circuits.erase(circuit_id);
            return false;
        }

        circuit->pending_hybrid.reset();
        circuit->established = true;

        if (native_mode && circuit->is_native_terminal()) {
            if (!circuit->attach_native_boundary_session(
                    *circuit->native_terminal_authorization,
                    std::move(terminal_session))) {

                (void)circuits.erase(circuit_id);
                return false;
            }
        }

        if (!send_all(
                connection_fd,
                wire.bytes.data(),
                wire.bytes.size())) {

            (void)circuits.erase(circuit_id);
            return false;
        }

        if (native_mode && circuit->is_native_terminal()) {
            std::cout
                << "AEGIS_EVENT=NATIVE_BOUNDARY_CONNECT "
                << "CIRCUIT_ID=" << circuit_id
                << " RESULT=SUCCESS\n";
        }


        if (native_mode) {
            std::cout
                << "Native authenticated circuit "
                << circuit_id
                << " key confirmation completed\n";
        }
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


    if (cell.header.message_type ==
            MessageType::circuit_retire) {

        using namespace aegis::protocol;

        if (!native_mode || native_runtime == nullptr)
            return false;

        const auto& header = cell.header;

        auto* circuit = circuits.find(header.circuit_id);

        if (circuit == nullptr ||
            !circuit->established ||
            circuit->handshake_state !=
                aegis::relay::HandshakeState::established) {
            return false;
        }

        RecursiveRetirementEnvelope retirement{};

        if (!open_encrypted_retirement(
                cell,
                config.relay_id,
                circuit->hop_key,
                retirement)) {

            std::cerr
                << "AEGIS_EVENT=NATIVE_RETIREMENT "
                << "RESULT=AUTHENTICATION_REJECTED\n";

            return false;
        }

        const bool terminal = circuit->is_native_terminal();

        const auto* target =
            circuit->native_forwarding_target();

        if ((terminal && !retirement.downstream.empty()) ||
            (!terminal &&
                (target == nullptr ||
                 retirement.downstream.empty()))) {

            std::cerr
                << "AEGIS_EVENT=NATIVE_RETIREMENT "
                << "RESULT=INVALID_CHAIN\n";

            return false;
        }

        if (!circuit->consume_authenticated_data_sequence(
                header.sequence_number)) {

            std::cerr
                << "AEGIS_EVENT=NATIVE_RETIREMENT "
                << "RESULT=REPLAY_REJECTED\n";

            return false;
        }

        bool forwarded = terminal;

        if (!terminal) {
            RelayConfig retirement_config = config;

            retirement_config.next_hop_address =
                target->address;

            retirement_config.next_hop_port =
                target->port;

            retirement_config.next_hop_id =
                target->relay_id;

            Cell downstream{};

            downstream.header.protocol_version =
                hybrid_protocol_version;

            downstream.header.message_type =
                MessageType::circuit_retire;

            downstream.header.circuit_id =
                target->circuit_id;

            downstream.header.sequence_number =
                header.sequence_number;

            downstream.payload =
                std::move(retirement.downstream);

            const auto wire = serialize_cell(downstream);

            forwarded =
                wire.success() &&
                forward_cell(
                    retirement_config, wire.bytes);
        }

        // Authenticated retirement is irreversible locally.
        // A downstream transport failure must not reactivate
        // the local circuit or retain its traffic keys.

        circuit->retire_native_boundary_session();

        // Terminal admission consumes the durable replay store directly;
        // it does not create an intermediate allocation-registry entry.
        // Removing the terminal circuit must retain that replay tombstone.
        const bool allocation_retired = terminal ||
            native_runtime->retire_allocation(
                header.circuit_id);

        (void)circuits.erase(header.circuit_id);

        std::cout
            << "AEGIS_EVENT=NATIVE_RECURSIVE_RETIREMENT "
            << "CIRCUIT_ID=" << header.circuit_id
            << " RELAY_ID=" << config.relay_id
            << " TERMINAL=" << terminal
            << " LOCAL_STATE=RETIRED"
            << " ALLOCATION_RETIRED="
            << allocation_retired
            << " RESULT="
            << (forwarded && allocation_retired
                    ? "SUCCESS"
                    : "PARTIAL_FAILURE")
            << '\n';

        return forwarded && allocation_retired;
    }

    if (cell.header.message_type == MessageType::circuit_destroy) {
        if (native_mode)
            return false;

        const auto* circuit = circuits.find(cell.header.circuit_id);
        if (circuit == nullptr || !circuit->established ||
            !aegis::relay::verify_retirement(cell, config.relay_id, circuit->hop_key)) {
            std::cerr << "CIRCUIT_DESTROY rejected\n";
            return false;
        }


        if (native_mode) {
            auto* retiring =
                circuits.find(cell.header.circuit_id);

            if (retiring != nullptr)
                retiring->retire_native_boundary_session();
        }

        (void)circuits.erase(cell.header.circuit_id);

        if (native_mode) {
            std::cout
                << "AEGIS_EVENT=NATIVE_CIRCUIT_RETIRE "
                << "CIRCUIT_ID="
                << cell.header.circuit_id
                << " RESULT=SUCCESS\n";
        }

        std::cout << "Circuit " << cell.header.circuit_id << " retired\n";
        return true;
    }

    if (cell.header.message_type == MessageType::circuit_extend &&
        cell.header.protocol_version == hybrid_protocol_version) {
        using namespace aegis::crypto;
        using aegis::relay::ExtensionState;

        const auto& header = cell.header;
        auto* circuit = circuits.find(header.circuit_id);
        if (circuit == nullptr || !circuit->established ||
            circuit->is_native_terminal() ||
            circuit->handshake_state != aegis::relay::HandshakeState::established ||
            (!native_mode &&
             (!config.has_next_hop() ||
              config.next_hop_id.empty()))) {
            return false;
        }

        std::vector<std::uint8_t> plaintext{};
        if (!open_extension_layer(
                circuit->hop_key, header.protocol_version, header.circuit_id,
                header.sequence_number, config.relay_id,
                ExtensionDirection::request, cell.payload, plaintext)) {
            return false;
        }

        HybridExtensionEnvelope request{};
        std::optional<aegis::relay::AuthorizedDownstreamBinding>
            authorized_binding{};
        if (native_mode) {
            using namespace aegis::control;

            const auto trusted =
                native_resolver(circuit->native_initiator_id);

            if (!trusted ||
                !circuit->matches_native_initiator(
                    trusted->initiator_id,
                    trusted->initiator_keys)) {
                std::cerr
                    << "Native extension rejected: "
                    << "initiator credential invalid\n";
                return false;
            }

            // Recursive extension through an existing
            // authenticated and authorized downstream circuit.
            //
            // The inner extension payload remains opaque.
            // Only the next relay can authenticate and open it.
            if (!plaintext.empty() &&
                plaintext.front() ==
                    aegis::protocol::recursive_extension_marker) {

                using aegis::protocol::RecursiveExtensionEnvelope;
                using aegis::protocol::RecursiveExtensionKind;

                RecursiveExtensionEnvelope recursive{};

                if (!aegis::protocol::deserialize_recursive_extension(
                        plaintext,
                        RecursiveExtensionKind::request,
                        recursive)) {

                    std::cerr
                        << "Native recursive extension rejected: "
                        << "invalid envelope\n";

                    return false;
                }

                const auto* target =
                    circuit->native_forwarding_target();

                if (target == nullptr ||
                    circuit->extension_state !=
                        ExtensionState::established ||
                    recursive.downstream.header.circuit_id !=
                        target->circuit_id) {

                    std::cerr
                        << "Native recursive extension rejected: "
                        << "no matching authorized downstream\n";

                    return false;
                }

                if (!circuit->consume_extension_sequence(
                        header.sequence_number)) {

                    std::cerr
                        << "Native recursive extension rejected: "
                        << "invalid sequence\n";

                    return false;
                }

                RelayConfig recursive_config = config;

                recursive_config.next_hop_address =
                    target->address;

                recursive_config.next_hop_port =
                    target->port;

                recursive_config.next_hop_id =
                    target->relay_id;

                const auto retire_recursive = [&] {
                    std::cerr
                        << "AEGIS_EVENT=NATIVE_RECURSIVE_EXTENSION "
                        << "CIRCUIT_ID=" << header.circuit_id
                        << " RESULT=FAILED\n";

                    (void)circuits.erase(header.circuit_id);

                    return false;
                };

                DownstreamReply downstream{};

                downstream.expected =
                    recursive.downstream.header;

                downstream.expected.message_type =
                    MessageType::circuit_extended;

                const auto request_wire =
                    serialize_cell(recursive.downstream);

                if (!request_wire.success() ||
                    !forward_cell(
                        recursive_config,
                        request_wire.bytes,
                        &downstream)) {

                    return retire_recursive();
                }

                RecursiveExtensionEnvelope response{};

                const auto parsed =
                    deserialize_cell(
                        downstream.wire,
                        response.downstream);

                if (!parsed.success() ||
                    parsed.bytes_consumed !=
                        downstream.wire.size() ||
                    response.downstream.header.protocol_version !=
                        recursive.downstream.header.protocol_version ||
                    response.downstream.header.circuit_id !=
                        recursive.downstream.header.circuit_id ||
                    response.downstream.header.sequence_number !=
                        recursive.downstream.header.sequence_number ||
                    response.downstream.header.message_type !=
                        MessageType::circuit_extended) {

                    return retire_recursive();
                }

                // Revalidate the initiator after downstream I/O.
                const auto current =
                    native_resolver(circuit->native_initiator_id);

                if (!current ||
                    !circuit->matches_native_initiator(
                        current->initiator_id,
                        current->initiator_keys)) {

                    return retire_recursive();
                }

                SerializedCircuitExtension response_body{};

                Cell reply{};
                reply.header = header;
                reply.header.message_type =
                    MessageType::circuit_extended;

                if (!aegis::protocol::serialize_recursive_extension(
                        response,
                        RecursiveExtensionKind::reply,
                        response_body) ||
                    !seal_extension_layer(
                        circuit->hop_key,
                        header.protocol_version,
                        header.circuit_id,
                        header.sequence_number,
                        config.relay_id,
                        ExtensionDirection::reply,
                        response_body,
                        reply.payload)) {

                    return retire_recursive();
                }

                const auto reply_wire =
                    serialize_cell(reply);

                if (!reply_wire.success() ||
                    !send_all(
                        connection_fd,
                        reply_wire.bytes.data(),
                        reply_wire.bytes.size())) {

                    return retire_recursive();
                }

                std::cout
                    << "AEGIS_EVENT=NATIVE_RECURSIVE_EXTENSION "
                    << "CIRCUIT_ID=" << header.circuit_id
                    << " RELAY_ID=" << config.relay_id
                    << " RESULT=FORWARDED\n";

                return true;
            }

            const auto now = std::time(nullptr);

            GrantedExtensionRequest granted{};
            SignedExtensionGrantV1 token{};

            if (now <= 0 ||
                !deserialize_granted_extension_request(
                    plaintext, granted) ||
                !decode_signed_extension_grant_v1(
                    granted.signed_grant, token) ||
                !native_runtime->authorize_extension(
                    token,
                    header.circuit_id,
                    trusted->relay_trust,
                    static_cast<std::uint64_t>(now))) {
                std::cerr
                    << "Native extension rejected: "
                    << "authorization invalid\n";
                return false;
            }

            const auto& grant = token.grant;

            authorized_binding =
                aegis::relay::AuthorizedDownstreamBinding{
                    grant.next_relay_id,
                    grant.next_relay_instance_id,
                    grant.next_address,
                    grant.next_port,
                    grant.downstream_circuit_id(),
                    grant.inventory_generation,
                    grant.direction ==
                        ExtensionGrantDirection::outbound
                        ? aegis::relay::CircuitDirection::forward
                        : aegis::relay::CircuitDirection::returning
                };

            if (grant.next_circuit_id == 0 ||
                grant.next_circuit_id == grant.circuit_id ||
                grant.circuit_id != header.circuit_id) {
                return false;
            }

            authorized_binding->incoming_circuit_id =
                grant.circuit_id;

            if (!authorized_binding->structurally_valid())
                return false;

            request = std::move(granted.extension);

        } else if (const auto& fixture = config.extension_grant_fixture) {
            using namespace aegis::control;
            GrantedExtensionRequest granted{};
            SignedExtensionGrantV1 token{};
            const auto now = std::time(nullptr);

            auto expected = fixture->binding;
            expected.next_address = config.next_hop_address;
            expected.next_port = static_cast<std::uint16_t>(config.next_hop_port);
            if (now < 0 || expected.circuit_id != header.circuit_id ||
                !deserialize_granted_extension_request(plaintext, granted) ||
                !decode_signed_extension_grant_v1(granted.signed_grant, token) ||
                !verify_extension_grant_binding_v1(
                    token.grant, token.signature, fixture->issuer_keys,
                    expected, static_cast<std::uint64_t>(now))) {
                std::cerr << "Hybrid extension rejected: missing or invalid grant\n";
                return false;
            }
            const auto& grant = token.grant;

            authorized_binding =
                aegis::relay::AuthorizedDownstreamBinding{
                    grant.next_relay_id,
                    grant.next_relay_instance_id,
                    grant.next_address,
                    grant.next_port,
                    grant.next_circuit_id,
                    grant.inventory_generation,
                    grant.direction ==
                        ExtensionGrantDirection::outbound
                        ? aegis::relay::CircuitDirection::forward
                        : aegis::relay::CircuitDirection::returning,
                    grant.circuit_id
                };

            if (!authorized_binding->structurally_valid()) {
                return false;
            }

            request = std::move(granted.extension);
        } else if (!deserialize_hybrid_extension(
                       plaintext, HybridExtensionKind::request, request)) {
            return false;
        }

        if ((native_mode &&
             (!authorized_binding ||
              request.relay_id != authorized_binding->relay_id)) ||
            (!native_mode &&
             request.relay_id != config.next_hop_id) ||
            request.handshake.header.circuit_id !=
                (native_mode
                    ? authorized_binding->circuit_id
                    : header.circuit_id)) {
            std::cerr << "Hybrid extension rejected: request or target invalid\n";
            return false;
        }

        const auto& inner = request.handshake.header;
        const bool creating =
            inner.message_type == MessageType::circuit_create;

        if (native_mode && creating) {
            using namespace aegis::control;

            if (!authorized_binding ||
                !circuit->native_initiator_keys ||
                circuit->native_initiator_id.empty()) {
                return false;
            }

            const auto expected_direction =
                authorized_binding->direction ==
                    aegis::relay::CircuitDirection::forward
                ? ExtensionGrantDirection::outbound
                : ExtensionGrantDirection::return_path;

            const auto matches_downstream =
                [&](const auto& expected) {
                    return
                        expected.relay_id ==
                            authorized_binding->relay_id &&
                        expected.relay_instance_id ==
                            authorized_binding->instance_id &&
                        expected.circuit_id ==
                            inner.circuit_id &&
                        expected.inventory_generation ==
                            authorized_binding->inventory_generation &&
                        expected.direction ==
                            expected_direction;
                };

            const auto matches_owner =
                [&](const auto& ownership) {
                    return circuit->matches_native_initiator(
                        ownership.initiator_id,
                        ownership.initiator_keys);
                };

            NativeSessionAdmission downstream_session{};
            NativeSessionPayloadInfo downstream_info{};
            std::array<std::uint8_t, 32> downstream_digest{};
            if (!decode_native_session_admission(
                    request.handshake.payload, downstream_session) ||
                !inspect_native_session_payload(
                    downstream_session.inner,
                    downstream_info, downstream_digest) ||
                !matches_downstream(downstream_info) ||
                !matches_owner(downstream_info))
                return false;

            // This relay performs structural routing checks only.
            // The target independently authenticates its certificate
            // against its own current Trust before consuming replay.
            const auto& downstream_payload = downstream_session.inner;

            CircuitCreateV2Payload parsed_create{};
            NativeTerminalAdmission terminal{};

            if (decode_native_terminal_admission(
                    downstream_payload, terminal)) {

                const auto& expected =
                    terminal.authorization.binding;

                const auto expected_boundary =
                    expected_direction ==
                        ExtensionGrantDirection::outbound
                    ? NativeBoundary::exit
                    : NativeBoundary::edge;

                const auto now = std::time(nullptr);

                if (now <= 0 ||
                    !matches_downstream(expected) ||
                    !matches_owner(terminal.ownership) ||
                    expected.boundary != expected_boundary ||
                    expected.expires_at_unix_seconds <=
                        static_cast<std::uint64_t>(now) ||
                    !deserialize_circuit_create_v2(
                        terminal.handshake.request,
                        parsed_create)) {

                    std::cerr
                        << "Native terminal extension "
                        << "admission mismatch\n";

                    return false;
                }

                std::cout
                    << "AEGIS_EVENT=NATIVE_EXTENSION_ADMISSION "
                    << "CIRCUIT_ID=" << inner.circuit_id
                    << " RELAY_ID=" << expected.relay_id
                    << " TYPE=TERMINAL"
                    << " RESULT=STRUCTURAL_ACCEPTANCE\n";

            } else {
                NativeAdmissionEnvelope downstream_admission{};
                SignedNativeAllocationContext downstream_allocation{};
                NativeInitiatorBinding downstream_initiator{};
                NativeHandshakeEnvelope downstream_handshake{};

                if (!decode_native_admission(
                        downstream_payload,
                        downstream_admission) ||
                    !decode_signed_native_allocation(
                        downstream_admission.allocation,
                        downstream_allocation) ||
                    !decode_native_initiator_wire(
                        downstream_admission.initiator,
                        downstream_initiator) ||
                    !decode_native_handshake(
                        downstream_admission.handshake,
                        downstream_handshake) ||
                    !deserialize_circuit_create_v2(
                        downstream_handshake.request,
                        parsed_create)) {

                    std::cerr
                        << "Native downstream admission malformed\n";

                    return false;
                }

                const auto& expected =
                    downstream_allocation.expected_binding;

                const auto now = std::time(nullptr);

                if (now <= 0 ||
                    !matches_downstream(expected) ||
                    !matches_owner(downstream_initiator) ||
                    expected.expires_at_unix_seconds <=
                        static_cast<std::uint64_t>(now)) {

                    std::cerr
                        << "Native downstream allocation mismatch\n";

                    return false;
                }

                std::cout
                    << "AEGIS_EVENT=NATIVE_EXTENSION_ADMISSION "
                    << "CIRCUIT_ID=" << inner.circuit_id
                    << " RELAY_ID=" << expected.relay_id
                    << " TYPE=INTERMEDIATE"
                    << " RESULT=STRUCTURAL_ACCEPTANCE\n";
            }

            // Structural acceptance is not authentication.
            // The downstream relay independently verifies
            // signatures, Trust credentials, authorization,
            // handshake ownership and durable replay state.
        }

        if (creating ? circuit->extension_state != ExtensionState::idle :
            (circuit->extension_state != ExtensionState::pending ||
             circuit->pending_extension_handshake_sequence != inner.sequence_number)) {
            return false;
        }

        if (!creating &&
            circuit->pending_authorized_binding != authorized_binding) {
            std::cerr << "Hybrid extension endpoint mismatch\n";
            return false;
        }

        if (!circuit->consume_extension_sequence(header.sequence_number) ||
            (creating && !circuit->begin_extension())) {
            return false;
        }

        if (creating) {
            circuit->pending_authorized_binding = authorized_binding;
        }

        RelayConfig downstream_config = config;

        if (authorized_binding) {
            downstream_config.next_hop_address =
                authorized_binding->address;
            downstream_config.next_hop_port =
                authorized_binding->port;
            downstream_config.next_hop_id =
                authorized_binding->relay_id;
        }

        const auto abort = [&] {
            circuit->pending_authorized_binding.reset();
            circuit->pending_extension_handshake_sequence.reset();
            (void)circuit->abort_extension();
            return false;
        };

        DownstreamReply downstream{};
        downstream.expected = inner;
        downstream.expected.message_type = creating
            ? MessageType::circuit_created : MessageType::circuit_confirmed;
        const auto request_wire = serialize_cell(request.handshake);
        if (!request_wire.success() ||
            !forward_cell(downstream_config, request_wire.bytes, &downstream)) {
            return abort();
        }

        HybridExtensionEnvelope response{};
        response.relay_id = request.relay_id;
        if (!deserialize_cell(downstream.wire, response.handshake).success()) {
            return abort();
        }

        SerializedCircuitExtension response_body{};
        Cell reply{};
        reply.header = header;
        reply.header.message_type = MessageType::circuit_extended;
        if (!serialize_hybrid_extension(
                response, HybridExtensionKind::reply, response_body) ||
            !seal_extension_layer(
                circuit->hop_key, header.protocol_version, header.circuit_id,
                header.sequence_number, config.relay_id, ExtensionDirection::reply,
                response_body, reply.payload)) {
            return abort();
        }

        const auto reply_wire = serialize_cell(reply);
        if (!reply_wire.success() ||
            !send_all(connection_fd, reply_wire.bytes.data(), reply_wire.bytes.size())) {
            return abort();
        }

        if (creating) {
            circuit->pending_extension_handshake_sequence = inner.sequence_number;
            return true;
        }

        circuit->pending_extension_handshake_sequence.reset();

        const bool committed = authorized_binding
            ? circuit->commit_authorized_extension(*authorized_binding)
            : circuit->commit_extension(
                {request.relay_id, inner.circuit_id});

        circuit->pending_authorized_binding.reset();

        if (!committed) {
            return abort();
        }
        std::cout << "Hybrid extension completed to " << request.relay_id << '\n';
        return true;
    }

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

        // Enforce the canonical native data nonce before AEAD.
        // Extension nonce domains cannot be used for data.
        if (native_mode &&
            (cell.header.protocol_version != hybrid_protocol_version ||
             cell.header.sequence_number == 0 ||
             layer.nonce != aegis::crypto::make_cell_nonce(
                 cell.header.sequence_number))) {

            std::cerr
                << "AEGIS_EVENT=NATIVE_DATA_NONCE "
                << "CIRCUIT_ID="
                << cell.header.circuit_id
                << " RESULT=REJECTED\n";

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

        if (!circuit->consume_authenticated_data_sequence(
                cell.header.sequence_number)) {

            if (!plaintext.empty())
                OPENSSL_cleanse(
                    plaintext.data(), plaintext.size());

            std::cerr << "RELAY_DATA rejected: replay or stale sequence\n";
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


        // Native terminal traffic must never reach the
        // legacy fixed-route or terminal plaintext handlers.
        if (circuit->is_native_terminal()) {
            auto* boundary =
                circuit->active_native_boundary_session();

            if (boundary == nullptr) {
                if (!plaintext.empty())
                    OPENSSL_cleanse(
                        plaintext.data(), plaintext.size());

                circuit->retire_native_boundary_session();
                (void)circuits.erase(
                    cell.header.circuit_id);

                std::cerr
                    << "AEGIS_EVENT=NATIVE_TERMINAL_UNAVAILABLE "
                    << "CIRCUIT_ID="
                    << cell.header.circuit_id
                    << " RESULT=REJECTED\n";

                return false;
            }

            const auto bytes = plaintext.size();

            const auto result =
                boundary->send_record(plaintext);

            if (!plaintext.empty())
                OPENSSL_cleanse(
                    plaintext.data(), plaintext.size());

            if (result !=
                aegis::control::NativeBoundarySession::
                    Result::success) {

                circuit->retire_native_boundary_session();
                (void)circuits.erase(
                    cell.header.circuit_id);

                std::cerr
                    << "AEGIS_EVENT=NATIVE_TERMINAL_SEND "
                    << "CIRCUIT_ID="
                    << cell.header.circuit_id
                    << " RESULT=FAILED\n";

                return false;
            }

            std::cout
                << "AEGIS_EVENT=NATIVE_TERMINAL_SEND "
                << "CIRCUIT_ID="
                << cell.header.circuit_id
                << " BYTES=" << bytes
                << " RESULT=SUCCESS\n";

            return true;
        }


        if (native_mode) {
            const auto trusted =
                native_resolver
                    ? native_resolver(
                        circuit->native_initiator_id)
                    : std::nullopt;

            if (!trusted ||
                !circuit->matches_native_initiator(
                    trusted->initiator_id,
                    trusted->initiator_keys)) {

                if (!plaintext.empty())
                    OPENSSL_cleanse(
                        plaintext.data(), plaintext.size());

                (void)circuits.erase(
                    cell.header.circuit_id);

                std::cerr
                    << "AEGIS_EVENT=NATIVE_FORWARDING "
                    << "CIRCUIT_ID="
                    << cell.header.circuit_id
                    << " RESULT=INVALID_INITIATOR\n";

                return false;
            }
        }

        const auto* native_target =
            circuit->native_forwarding_target();


        // Native circuits must never inherit a legacy
        // configured next hop when authorization is absent.
        if (native_mode && native_target == nullptr) {

            if (!plaintext.empty())
                OPENSSL_cleanse(
                    plaintext.data(), plaintext.size());

            (void)circuits.erase(cell.header.circuit_id);

            std::cerr
                << "AEGIS_EVENT=NATIVE_FORWARDING "
                << "CIRCUIT_ID="
                << cell.header.circuit_id
                << " RESULT=NO_AUTHORIZED_TARGET\n";

            return false;
        }

        const bool grant_required =
            native_mode ||
            config.extension_grant_fixture.has_value();

        RelayConfig data_config = config;

        if (native_target != nullptr) {
            data_config.next_hop_address = native_target->address;
            data_config.next_hop_port = native_target->port;
            data_config.next_hop_id = native_target->relay_id;
        } else if (grant_required) {
            std::cerr
                << "RELAY_DATA rejected: no authorized forwarding binding\n";
            return false;
        }

        if (data_config.has_next_hop()) {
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
            forwarded_cell.header.protocol_version =
                cell.header.protocol_version;
            forwarded_cell.header.message_type =
                MessageType::relay_data;
            forwarded_cell.header.circuit_id =
                native_target != nullptr
                    ? native_target->circuit_id
                    : cell.header.circuit_id;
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
                    data_config,
                    forwarded_result.bytes,
                    nullptr,
                    native_mode)) {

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

    RelayConfig config = parse_config(argc, argv);

    aegis::relay::NativeRuntime native_runtime;

    const bool fixed_route_configured =
        !config.next_hop_address.empty() ||
        !config.next_hop_id.empty();

    const bool laboratory_fixture_configured =
        std::getenv("AEGIS_EXTENSION_LAB_BINDING") != nullptr ||
        std::getenv("AEGIS_EXTENSION_LAB_ISSUER_PIN") != nullptr;

    if (!native_runtime.initialize(
            fixed_route_configured,
            laboratory_fixture_configured)) {
        std::cerr
            << "Native runtime security initialization failed\n";
        return EXIT_FAILURE;
    }

    if(!native_runtime.enabled() && (std::getenv("AEGIS_NATIVE_LISTENER_POLICY") ||
        std::getenv("AEGIS_NATIVE_TRANSPORT_TABLE"))){
        std::cerr<<"Native listener/transport policy requires native mode\n";
        return EXIT_FAILURE;
    }

    if (!configure_extension_grant_fixture(config)) {
        std::cerr << "Invalid extension grant fixture configuration\n";
        return EXIT_FAILURE;
    }

    const char* key_path = std::getenv("AEGIS_RELAY_HYBRID_KEY_FILE");
    RelaySigningKeys signing_keys{};
    if (key_path != nullptr && !load_relay_signing_keys(key_path, signing_keys)) {
        std::cerr << "Could not load relay hybrid signing keys\\n";
        return EXIT_FAILURE;
    }

    const char* instance_path_value = std::getenv("AEGIS_RELAY_PROBE_INSTANCE_ID");
    const std::string_view probe_instance_id =
        instance_path_value != nullptr ? instance_path_value : "";

    aegis::relay::NativeTrustRuntime native_trust;
    NativeTrustResolver native_resolver{};
    NativeBoundaryResolver native_boundary_resolver{};
    NativeAuthenticatedBoundaryResolver native_authenticated_boundary_resolver{};

    if (native_runtime.enabled()) {
        if (key_path == nullptr ||
            probe_instance_id.empty() ||
            !native_trust.initialize(
                config.relay_id,
                probe_instance_id)) {
            std::cerr
                << "Native Trust receiver initialization failed\n";
            return EXIT_FAILURE;
        }

        native_resolver =
            [&native_trust](std::string_view identity)
                -> std::optional<NativeResolvedAdmission>
            {
                auto credential =
                    native_trust.resolve(identity);

                if (!credential)
                    return std::nullopt;

                return NativeResolvedAdmission{
                    credential->relay_trust,
                    credential->initiator_id,
                    credential->initiator_keys
                };
            };


        native_authenticated_boundary_resolver =
            [&native_trust](
                aegis::control::ExtensionGrantDirection direction,
                aegis::control::NativeBoundaryAddressFamily family) {
                return native_trust.resolve_authenticated_boundary(
                    direction, family);
            };

        native_boundary_resolver =
            [&native_trust](
                aegis::control::ExtensionGrantDirection direction,
                aegis::control::NativeBoundaryAddressFamily family)
            {
                return native_trust.resolve_boundary(
                    direction, family);
            };

        std::cout
            << "Authenticated native Trust resolver initialized\n";
    }

    // Do not allow native mode to fall through into
    // legacy fixed-route forwarding.
    if (native_runtime.enabled() &&
        !aegis::relay::native_listener_policy(config.relay_id, probe_instance_id)) {
        std::cerr
            << "Native storage initialized; "
            << "authenticated circuit dispatch not yet enabled\n";
        return EXIT_FAILURE;
    }


    if (instance_path_value != nullptr &&
        (key_path == nullptr || probe_instance_id.empty() ||
         probe_instance_id.size() > 128)) {
        std::cerr << "Relay probes require signing keys and a valid instance ID\n";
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

        if(native_runtime.enabled() &&
            !aegis::relay::native_listener_policy(config.relay_id, probe_instance_id)){
            ::close(connection_fd);
            std::cerr<<"Native listener policy withdrawn; terminating relay\n";
            return EXIT_FAILURE;
        }
        const bool success =
            process_connection(
                connection_fd,
                peer_address,
                config,
                circuits,
                key_path != nullptr ? &signing_keys : nullptr,
                probe_instance_id,
                &native_runtime,
                native_resolver,
                native_boundary_resolver,
                native_authenticated_boundary_resolver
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
