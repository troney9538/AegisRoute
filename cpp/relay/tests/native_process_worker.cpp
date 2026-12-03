// Deliberately compile the actual relay handlers into a test-only executable.
// The production main and its startup interlock are never modified or invoked.
#define main aegis_production_relay_main
#include "../src/main.cpp"
#undef main
#include "native_process_fixture.hpp"
#include <aegis/control/native_boundary_peer_driver.hpp>

namespace nf = native_process_fixture;
using namespace aegis;

static int relay_worker(const nf::fs::path& dir, const std::string& id,
        int listener, int events, const std::string& policy) {
    const auto local = dir / id;
    const auto env = [](const char* k, const std::string& v) {
        nf::require(::setenv(k, v.c_str(), 1) == 0, "set fixture environment");
    };
    ::unsetenv("AEGIS_EXTENSION_LAB_BINDING");
    ::unsetenv("AEGIS_EXTENSION_LAB_ISSUER_PIN");
    env("AEGIS_NATIVE_ROUTING", "1");
    env("AEGIS_NATIVE_REPLAY_DATABASE", (local / "allocation.db").string());
    env("AEGIS_NATIVE_STORAGE_POLICY", policy);
    env("AEGIS_NATIVE_TRUST_AUTHORITY_PIN", (dir / "authority.pub").string());
    env("AEGIS_NATIVE_TRUST_SNAPSHOT", (local / "snapshot").string());
    env("AEGIS_NATIVE_TRUST_REPLAY_DATABASE", (local / "trust.db").string());
    env("AEGIS_NATIVE_TRUST_GENERATION", "7");

    relay::NativeRuntime runtime;
    relay::NativeTrustRuntime trust;
    nf::require(runtime.initialize(false, false) && runtime.enabled(), "managed native storage initialization");
    nf::require(trust.initialize(id, id + "-instance"), "authenticated Trust runtime initialization");
    RelaySigningKeys keys{};
    nf::require(load_relay_signing_keys((dir / (id + ".private")).c_str(), keys), "relay's own signing keys");
    NativeTrustResolver resolve = [&trust](std::string_view identity)
            -> std::optional<NativeResolvedAdmission> {
        auto c = trust.resolve(identity);
        if (!c) return std::nullopt;
        return NativeResolvedAdmission{c->relay_trust, c->initiator_id, c->initiator_keys};
    };
    NativeBoundaryResolver boundary = [&trust](auto d, auto f) { return trust.resolve_boundary(d, f); };
    NativeAuthenticatedBoundaryResolver authenticated = [&trust](auto d, auto f) {
        return trust.resolve_authenticated_boundary(d, f);
    };
    RelayConfig config{}; config.relay_id = id;
    relay::CircuitStateTable circuits;
    nf::emit(events, {.kind=0, .ok=1});
    while (true) {
        sockaddr_storage peer{}; socklen_t size = sizeof(peer);
        const int fd = ::accept4(listener, reinterpret_cast<sockaddr*>(&peer), &size, SOCK_CLOEXEC);
        if (fd < 0 && errno == EINTR) continue;
        nf::require(fd >= 0 && configure_socket_timeouts(fd), "worker accept/timeouts");
        protocol::SerializedHeader peek{}; protocol::CellHeader header{};
        ssize_t got;
        do { got = ::recv(fd, peek.data(), peek.size(), MSG_PEEK | MSG_WAITALL); }
        while (got < 0 && errno == EINTR);
        const bool parsed = got == static_cast<ssize_t>(peek.size()) &&
                protocol::deserialize_header(peek, header);
        const bool ok = parsed && process_connection(fd, peer, config, circuits, &keys,
                id + "-instance", &runtime, resolve, boundary, authenticated);
        ::close(fd);
        nf::emit(events, {.circuit=header.circuit_id, .state_size=circuits.size(), .kind=1,
                .type=static_cast<std::uint32_t>(header.message_type), .ok=ok ? 1U : 0U});
        std::cout.flush(); std::cerr.flush();
    }
}

static int boundary_worker(const nf::fs::path& dir, int listener, int events) {
    using namespace aegis::control;
    const auto c = nf::load_credentials(dir);
    const auto authority = nf::load_public(dir / "authority.pub");
    const auto terminal = nf::terminal_trust(c, authority);
    RelaySigningKeys keys{};
    nf::require(load_relay_signing_keys((dir / "BOUNDARY.private").c_str(), keys), "boundary's own signing keys");
    nf::emit(events, {.kind=0, .ok=1});
    const int fd = ::accept4(listener, nullptr, nullptr, SOCK_CLOEXEC);
    nf::require(fd >= 0, "boundary accept");
    NativeBoundaryPeerParameters p{};
    p.handshake.authorization = c.terminal; p.handshake.trusted = terminal;
    p.handshake.circuit_id = c.terminal.binding.circuit_id; p.handshake.direction = c.direction;
    p.handshake.boundary_keys = nf::load_public(dir / "BOUNDARY.pub");
    p.relay_keys = nf::load_public(dir / (terminal.relay.relay_id + ".pub"));
    NativeBoundaryPeerDriver driver(fd);
    const auto authorized = [c, terminal]() {
        return verify_native_terminal_authorization(c.terminal, terminal,
                c.terminal.binding.circuit_id, c.direction, native_credential_time());
    };
    auto session = driver.establish(p, keys.ed25519, keys.ml_dsa,
            native_credential_time, NativeBoundaryPeerDriver::Clock::now() + std::chrono::seconds(60), authorized);
    nf::require(bool(session), "real hybrid boundary handshake, result=" + std::to_string(static_cast<int>(driver.result())));
    const nf::Bytes expected{'N','A','T','I','V','E','-','P','R','O','C','E','S','S'};
    nf::Bytes plaintext;
    nf::require(session->receive_record(plaintext, std::chrono::milliseconds(10000)) ==
            NativeBoundarySession::Result::success && plaintext == expected, "boundary recovered exact application bytes");
    nf::emit(events, {.kind=2, .ok=1});
    // No duplicate record may arrive; retirement must close the boundary socket.
    plaintext.clear();
    nf::require(session->receive_record(plaintext, std::chrono::milliseconds(10000)) !=
            NativeBoundarySession::Result::success && plaintext.empty(), "no replay/post-retirement application record");
    nf::emit(events, {.kind=3, .ok=1});
    return 0;
}

int main(int argc, char** argv) {
    ::alarm(90); ::signal(SIGPIPE, SIG_IGN); ::umask(0077);
    try {
        nf::require(argc == 7 && ::geteuid() != 0, "unprivileged worker arguments");
        const nf::fs::path dir = argv[2];
        const std::string id = argv[3];
        const int listener = std::stoi(argv[4]), events = std::stoi(argv[5]);
        if (std::string(argv[1]) == "relay") return relay_worker(dir, id, listener, events, argv[6]);
        nf::require(std::string(argv[1]) == "boundary", "known worker role");
        return boundary_worker(dir, listener, events);
    } catch (const std::exception& e) {
        std::cerr << "FAIL: " << e.what() << std::endl; return 1;
    }
}
