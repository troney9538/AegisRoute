#include "tcp_connect.hpp"
#include "tcp_endpoint.hpp"

#include <aegis/control/health_report_decode_v3.hpp>
#include <aegis/control/relay_inventory_frame_v1.hpp>
#include <aegis/control/relay_probe_message_v1.hpp>
#include <aegis/persistence/sqlite_reporter_sequence.hpp>
#include <aegis/protocol/cell_serialization.hpp>
#include <aegis/protocol/serialization.hpp>

#include <openssl/rand.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstring>
#include <cstdlib>
#include <initializer_list>
#include <iostream>
#include <span>

namespace {

using namespace aegis::control;
using namespace aegis::crypto;
using namespace aegis::protocol;
using Clock = std::chrono::steady_clock;

struct File {
    int fd;
    ~File() { if (fd >= 0) ::close(fd); }
    File(const File&) = delete;
    File& operator=(const File&) = delete;
    explicit File(int value) : fd(value) {}
};

bool read_exact(int fd, std::span<std::uint8_t> bytes)
{
    while (!bytes.empty()) {
        const auto count = ::read(fd, bytes.data(), bytes.size());
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0)
            return false;
        bytes = bytes.subspan(static_cast<std::size_t>(count));
    }
    return true;
}

bool read_key_file(const char* path, bool private_key,
                   std::span<std::uint8_t> first, std::span<std::uint8_t> second)
{
    const File file(::open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK));
    struct stat info{};
    if (file.fd < 0 || ::fstat(file.fd, &info) != 0 ||
        !S_ISREG(info.st_mode) || info.st_nlink != 1 ||
        info.st_size != static_cast<off_t>(first.size() + second.size()))
        return false;

    if (private_key && (info.st_uid != ::geteuid() ||
                       (info.st_mode & (S_IRWXG | S_IRWXO)) != 0))
        return false;

    return read_exact(file.fd, first) && read_exact(file.fd, second);
}

bool configure_timeouts(int fd)
{
    const timeval timeout{3, 0};
    return ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0 &&
           ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == 0;
}

bool send_all(int fd, std::span<const std::uint8_t> bytes)
{
    while (!bytes.empty()) {
        const auto count = ::send(fd, bytes.data(), bytes.size(), MSG_NOSIGNAL);
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0)
            return false;
        bytes = bytes.subspan(static_cast<std::size_t>(count));
    }
    return true;
}

bool probe(const aegis::relay::TcpEndpoint& endpoint, std::string_view relay_id,
           std::string_view instance_id, const HybridPublicKeys& pinned,
           std::chrono::milliseconds& rtt)
{
    RelayProbeNonceV1 nonce{};
    if (RAND_bytes(nonce.data(), static_cast<int>(nonce.size())) != 1)
        return false;

    Cell request{};
    request.header.message_type = MessageType::heartbeat;
    request.payload.assign(nonce.begin(), nonce.end());
    const auto wire = serialize_cell(request);

    const File socket(::socket(endpoint.family, SOCK_STREAM | SOCK_CLOEXEC, 0));
    if (!wire.success() || socket.fd < 0 || !configure_timeouts(socket.fd) ||
        !aegis::relay::connect_with_timeout(
            socket.fd, reinterpret_cast<const sockaddr*>(&endpoint.address),
            endpoint.length, 3000))
        return false;

    const auto started = Clock::now();
    SerializedHeader raw{};
    CellHeader reply{};
    HybridSignature signature{};
    if (!send_all(socket.fd, wire.bytes) || !read_exact(socket.fd, raw) ||
        !deserialize_header(raw, reply) || reply.magic_value != magic ||
        reply.protocol_version != version || reply.message_type != MessageType::heartbeat ||
        reply.flags != 0 || reply.circuit_id != 0 || reply.sequence_number != 0 ||
        reply.payload_length != signature.ed25519.size() + signature.ml_dsa_65.size() ||
        !read_exact(socket.fd, signature.ed25519) ||
        !read_exact(socket.fd, signature.ml_dsa_65))
        return false;

    rtt = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - started);
    std::vector<std::uint8_t> proof{};
    return encode_relay_probe_message_v1(relay_id, instance_id, nonce, proof) &&
           hybrid_verify(pinned, proof, signature);
}

bool submit(std::string_view path, std::span<const std::uint8_t> payload,
            const HybridSignature& signature)
{
    sockaddr_un address{};
    if (path.empty() || path.front() != '/' || path.size() >= sizeof(address.sun_path))
        return false;

    RelayInventoryLengthV1 length{};
    if (!encode_relay_inventory_length_v1(payload.size(), length))
        return false;

    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path, path.data(), path.size());
    const File socket(::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
    constexpr std::array<std::uint8_t, 8> request{'A', 'G', 'H', '3', 3, 1, 0, 0};
    std::array<std::uint8_t, 1> reply{};

    return socket.fd >= 0 && configure_timeouts(socket.fd) &&
        ::connect(socket.fd, reinterpret_cast<const sockaddr*>(&address),
                  sizeof(address)) == 0 &&
        send_all(socket.fd, request) && send_all(socket.fd, length) &&
        send_all(socket.fd, signature.ed25519) &&
        send_all(socket.fd, signature.ml_dsa_65) && send_all(socket.fd, payload) &&
        ::shutdown(socket.fd, SHUT_WR) == 0 &&
        read_exact(socket.fd, reply) && reply[0] == 0;
}

int publish_observation(
    const char* policy_socket, std::string_view relay_id, std::string_view instance_id,
    std::string_view reporter_id, std::string_view epoch, const char* sequence_db,
    std::uint64_t observed, std::chrono::milliseconds rtt,
    const Ed25519PrivateKey& ed, const MlDsa65PrivateKey& ml)
{
    using namespace aegis::persistence;
    const auto fail = [](const char* message) {
        std::cerr << message << '\n';
        return 1;
    };
    sqlite3* raw = nullptr;
    const auto opened = sqlite3_open_v2(
        sequence_db, &raw, SQLITE_OPEN_READWRITE | SQLITE_OPEN_NOFOLLOW, nullptr);
    const std::unique_ptr<sqlite3, decltype(&sqlite3_close)> db(raw, sqlite3_close);
    if (opened != SQLITE_OK ||
        sqlite3_exec(raw, "PRAGMA synchronous=FULL;", nullptr, nullptr, nullptr) != SQLITE_OK)
        return fail("Could not open reporter sequence database");

    const auto sequence = reserve_reporter_sequence(raw, reporter_id, epoch);
    if (!sequence)
        return fail("Could not reserve reporter sequence");

    SignedHealthReportFieldsV3 fields{};
    fields.relay_instance_id = instance_id;
    fields.health.reporter_id = reporter_id;
    fields.health.reporting_epoch = epoch;
    fields.health.sequence_number = *sequence;
    fields.health.generated_at_unix_ms = static_cast<std::uint64_t>(observed);
    fields.health.report.relay_id = relay_id;
    fields.health.report.status = RelayHealthStatus::healthy;
    fields.health.report.round_trip_time = rtt;

    std::vector<std::uint8_t> payload{};
    HybridSignature signature{};
    if (!encode_health_report_message_v3(fields, payload) ||
        payload.size() > max_health_report_bytes_v3 ||
        !hybrid_sign(ed, ml, payload, signature) ||
        !submit(policy_socket, payload, signature))
        return fail("Policy did not acknowledge the signed health report as applied");

    std::cout << "Policy applied signed health for " << relay_id
              << " at sequence " << *sequence << '\n';
    return 0;
}

} // namespace

int main(int argc, char* argv[])
{
    using namespace aegis::persistence;
    const auto fail = [](const char* message) {
        std::cerr << message << '\n';
        return 1;
    };

    if (argc > 1 && std::string_view{argv[1]} == "--probe-only") {
        if (argc != 6)
            return fail("Usage: aegis-report-health --probe-only ENDPOINT RELAY_ID INSTANCE_ID RELAY_PIN");

        aegis::relay::TcpEndpoint endpoint{};
        HybridPublicKeys pinned{};
        const std::string_view relay_id{argv[3]};
        const std::string_view instance_id{argv[4]};
        if (relay_id.empty() || relay_id.size() > 128 ||
            instance_id.empty() || instance_id.size() > 128 ||
            !aegis::relay::parse_tcp_endpoint(argv[2], endpoint) ||
            !read_key_file(argv[5], false, pinned.ed25519, pinned.ml_dsa_65))
            return fail("Invalid relay endpoint, identity, or relay pin");

        std::chrono::milliseconds rtt{};
        if (!probe(endpoint, relay_id, instance_id, pinned, rtt))
            return fail("Relay heartbeat could not be verified");

        const auto observed = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        if (observed <= 0)
            return fail("System clock could not timestamp the observation");

        std::cout << observed << '\t' << rtt.count() << '\n';
        return std::cout ? 0 : 1;
    }

    if (argc > 1 && std::string_view{argv[1]} == "--submit-observation") {
        if (argc != 10)
            return fail("Usage: aegis-report-health --submit-observation POLICY_SOCKET "
                        "RELAY_ID INSTANCE_ID REPORTER_ID EPOCH SEQUENCE_DB OBSERVED_MS RTT_MS");

        for (const std::string_view id : {argv[3], argv[4], argv[5], argv[6]}) {
            if (id.empty() || id.size() > 128)
                return fail("Reporter, epoch, relay, and instance IDs require 1 to 128 bytes");
        }

        const auto parse = [](std::string_view text, auto& value) {
            const auto [end, error] = std::from_chars(
                text.data(), text.data() + text.size(), value);
            return error == std::errc{} && end == text.data() + text.size();
        };
        std::uint64_t observed{};
        std::chrono::milliseconds::rep rtt{};
        if (!parse(argv[8], observed) || observed == 0 ||
            !parse(argv[9], rtt) || rtt < 0)
            return fail("Invalid observation timestamp or round-trip time");

        const char* key_path = std::getenv("AEGIS_REPORTER_KEY_FILE");
        Ed25519PrivateKey ed{};
        MlDsa65PrivateKey ml{};
        if (key_path == nullptr ||
            !read_key_file(key_path, true, {ed.data(), ed.size()}, {ml.data(), ml.size()}))
            return fail("Invalid reporter key");

        return publish_observation(
            argv[2], argv[3], argv[4], argv[5], argv[6], argv[7],
            observed, std::chrono::milliseconds{rtt}, ed, ml);
    }

    if (argc != 9)
        return fail("Usage: aegis-report-health POLICY_SOCKET ENDPOINT RELAY_ID INSTANCE_ID "
                    "RELAY_PIN REPORTER_ID EPOCH SEQUENCE_DB; set AEGIS_REPORTER_KEY_FILE");

    const char* key_path = std::getenv("AEGIS_REPORTER_KEY_FILE");
    HybridPublicKeys pinned{};
    Ed25519PrivateKey ed{};
    MlDsa65PrivateKey ml{};
    aegis::relay::TcpEndpoint endpoint{};
    for (const std::string_view id : {argv[3], argv[4], argv[6], argv[7]}) {
        if (id.empty() || id.size() > 128)
            return fail("Reporter, epoch, relay, and instance IDs require 1 to 128 bytes");
    }
    if (key_path == nullptr || !aegis::relay::parse_tcp_endpoint(argv[2], endpoint) ||
        !read_key_file(argv[5], false, pinned.ed25519, pinned.ml_dsa_65) ||
        !read_key_file(key_path, true, {ed.data(), ed.size()}, {ml.data(), ml.size()}))
        return fail("Invalid relay endpoint, relay pin, or reporter key");

    std::chrono::milliseconds rtt{};
    if (!probe(endpoint, argv[3], argv[4], pinned, rtt))
        return fail("Relay heartbeat could not be verified");

    const auto observed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    if (observed <= 0)
        return fail("System clock could not timestamp the observation");

    return publish_observation(
        argv[1], argv[3], argv[4], argv[6], argv[7], argv[8],
        static_cast<std::uint64_t>(observed), rtt, ed, ml);
}
