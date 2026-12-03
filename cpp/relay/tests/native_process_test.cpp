// Reuse the actual client entry-only telescoping implementation.
#define main aegis_production_client_main
#include "../../client/src/main.cpp"
#undef main
#include "native_process_fixture.hpp"
#include <set>

namespace nf = native_process_fixture;
using namespace aegis;
using namespace aegis::control;

static void make_fixture(const nf::fs::path& dir,
        const std::vector<std::unique_ptr<nf::Listener>>& listeners,
        const nf::Listener& boundary, bool returning, bool ipv6,
        const nf::Identity& authority, const nf::Identity& initiator,
        NativeCredentialSet& c, std::vector<NativeRelayTrustContext>& trust,
        NativeTerminalTrustContext& terminal) {
    const auto count = listeners.size(), now = native_credential_time();
    const auto expiry = now + 50;
    c.session_id = "native-process-session"; c.initiator_id = "native-process-client";
    c.initiator_keys = initiator.public_keys();
    c.direction = returning ? ExtensionGrantDirection::return_path : ExtensionGrantDirection::outbound;
    c.inventory_generation = 7; c.expires_at = now + 10;
    const std::string address = ipv6 ? "::1" : "127.0.0.1";
    nf::Bytes public_authority;
    nf::append(public_authority, authority.ed.public_key); nf::append(public_authority, authority.pq.public_key);
    nf::write_bytes(dir / "authority.pub", public_authority);
    // Controller private keys are never written to worker fixture files.
    nf::Identity boundary_identity; boundary_identity.save(dir, "BOUNDARY");
    std::vector<std::unique_ptr<nf::Identity>> identities;
    for (std::size_t i = 0; i < count; ++i) {
        const auto id = "R" + std::to_string(i + 1);
        auto keys = std::make_unique<nf::Identity>(); keys->save(dir, id);
        identities.push_back(std::move(keys));
        trust.push_back(nf::relay_trust(c, authority.public_keys(), id));
        trust.back().issuer_key_id = "process-test-issuer";
    }
    terminal.relay = trust.back();
    terminal.boundary = returning ? NativeBoundary::edge : NativeBoundary::exit;
    terminal.boundary_id = "BOUNDARY"; terminal.boundary_instance_id = "BOUNDARY-instance";
    terminal.boundary_address = address; terminal.boundary_port = boundary.port;
    for (std::size_t i = 0; i + 1 < count; ++i) {
        NativeIntermediateCredential h{}; ExtensionGrantV1 b{};
        b.issuer_key_id = trust[i].issuer_key_id;
        b.circuit_id = 8000 + i; b.next_circuit_id = 8001 + i;
        b.direction = c.direction; b.inventory_generation = 7;
        b.relay_id = trust[i].relay_id; b.relay_instance_id = trust[i].relay_instance_id;
        b.next_relay_id = trust[i+1].relay_id; b.next_relay_instance_id = trust[i+1].relay_instance_id;
        b.next_address = address; b.next_port = listeners[i+1]->port;
        b.expires_at_unix_seconds = expiry;
        nf::require(sign_native_allocation_context(b, authority.ed.private_key,
                authority.pq.private_key, h.allocation), "sign allocation");
        h.ownership.allocation = b; h.ownership.initiator_id = c.initiator_id;
        h.ownership.initiator_keys = c.initiator_keys;
        nf::require(sign_native_initiator_binding(h.ownership, authority.ed.private_key,
                authority.pq.private_key), "sign ownership");
        h.grant.grant = b;
        h.grant.grant.expires_at_unix_seconds = c.expires_at;
        nf::require(sign_extension_grant_v1(h.grant.grant, authority.ed.private_key,
                authority.pq.private_key, h.grant.signature), "sign extension grant");
        c.intermediates.push_back(std::move(h));
    }
    NativeTerminalBinding b{};
    b.issuer_key_id = trust.back().issuer_key_id; b.circuit_id = 8000 + count - 1;
    b.direction = c.direction; b.inventory_generation = 7;
    b.relay_id = terminal.relay.relay_id; b.relay_instance_id = terminal.relay.relay_instance_id;
    b.boundary = terminal.boundary; b.boundary_id = terminal.boundary_id;
    b.boundary_instance_id = terminal.boundary_instance_id;
    b.boundary_address = address; b.boundary_port = boundary.port; b.expires_at_unix_seconds = expiry;
    nf::require(sign_native_terminal_authorization(b, authority.ed.private_key,
            authority.pq.private_key, c.terminal), "sign terminal");
    c.terminal_ownership.terminal = b; c.terminal_ownership.initiator_id = c.initiator_id;
    c.terminal_ownership.initiator_keys = c.initiator_keys;
    nf::require(sign_native_terminal_initiator_binding(c.terminal_ownership,
            authority.ed.private_key, authority.pq.private_key) &&
            sign_native_credential_set(c, authority.ed.private_key, authority.pq.private_key) &&
            verify_native_credential_set(c, c.session_id, c.initiator_id,
                c.initiator_keys, c.direction, trust, terminal, now), "signed fixture route verifies");
    nf::Bytes wire;
    nf::require(encode_native_credential_wire(c, wire), "encode fixture credentials");
    nf::write_bytes(dir / "credentials.bin", wire);

    for (std::size_t i = 0; i < count; ++i) {
        const auto local = dir / trust[i].relay_id;
        nf::require(nf::fs::create_directory(local) && ::chmod(local.c_str(), 0700) == 0, "relay fixture directory");
        nf::database(local / "allocation.db", true, trust[i].relay_id);
        nf::database(local / "trust.db", false, trust[i].relay_id);
        SignedNativeTrustSnapshot s{};
        s.sequence = 1; s.issued_at = now; s.expires_at = expiry; s.trust = trust[i];
        NativeInitiatorCredential peer{};
        peer.identity = c.initiator_id; peer.keys = c.initiator_keys;
        peer.inventory_generation = 7; peer.expires_at = expiry;
        peer.revoked = false; peer.circuit_initiation_allowed = true;
        s.credentials.emplace(peer.identity, peer);
        NativeBoundaryCredential endpoint{};
        endpoint.boundary = terminal.boundary; endpoint.identity = terminal.boundary_id;
        endpoint.instance_id = terminal.boundary_instance_id;
        endpoint.address = address; endpoint.port = boundary.port;
        endpoint.inventory_generation = 7; endpoint.expires_at = expiry;
        endpoint.revoked = false; endpoint.identity_keys = boundary_identity.public_keys();
        s.boundaries.emplace(endpoint.boundary, endpoint);
        nf::require(sign_native_trust_snapshot(s, authority.ed.private_key, authority.pq.private_key) &&
                encode_native_trust_wire(s, wire), "sign relay Trust snapshot");
        nf::write_bytes(local / "snapshot", wire);
    }
}

static void send_cell(const RelayEndpoint& endpoint, const aegis::protocol::Cell& cell) {
    const int family = endpoint.address.find(':') == std::string::npos ? AF_INET : AF_INET6;
    const int fd = ::socket(family, SOCK_STREAM | SOCK_CLOEXEC, 0);
    nf::require(fd >= 0, "test client socket");
    sockaddr_storage storage{}; socklen_t len{};
    if (family == AF_INET) {
        auto* a = reinterpret_cast<sockaddr_in*>(&storage);
        a->sin_family = family; a->sin_port = htons(endpoint.port);
        nf::require(::inet_pton(family, endpoint.address.c_str(), &a->sin_addr) == 1, "IPv4 endpoint");
        len = sizeof(*a);
    } else {
        auto* a = reinterpret_cast<sockaddr_in6*>(&storage);
        a->sin6_family = family; a->sin6_port = htons(endpoint.port);
        nf::require(::inet_pton(family, endpoint.address.c_str(), &a->sin6_addr) == 1, "IPv6 endpoint");
        len = sizeof(*a);
    }
    if (::connect(fd, reinterpret_cast<sockaddr*>(&storage), len) != 0) {
        ::close(fd); throw std::runtime_error("test client connect");
    }
    const auto wire = aegis::protocol::serialize_cell(cell);
    const bool ok = wire.success() && send_all(fd, wire.bytes.data(), wire.bytes.size());
    ::shutdown(fd, SHUT_WR); ::close(fd);
    nf::require(ok, "send actual protocol cell to entry only");
}

static void scenario(const nf::fs::path& root, const nf::fs::path& worker,
        const std::string& policy, std::size_t count, bool ipv6, bool returning) {
    using aegis::protocol::MessageType;
    const auto label = std::to_string(count) + "hop-" + (ipv6 ? "ipv6-" : "ipv4-") +
            (returning ? "return" : "outbound");
    const auto dir = root / label;
    nf::require(nf::fs::create_directory(dir), "unique scenario directory");
    std::cout << "SCENARIO " << label << std::endl;
    std::vector<std::unique_ptr<nf::Listener>> listeners;
    for (std::size_t i = 0; i < count; ++i)
        listeners.push_back(std::make_unique<nf::Listener>(ipv6 ? AF_INET6 : AF_INET));
    nf::Listener boundary_listener(ipv6 ? AF_INET6 : AF_INET);
    nf::Identity authority, initiator;
    NativeCredentialSet credentials;
    std::vector<NativeRelayTrustContext> trust;
    NativeTerminalTrustContext terminal;
    make_fixture(dir, listeners, boundary_listener, returning, ipv6,
            authority, initiator, credentials, trust, terminal);
    auto boundary = nf::spawn(worker, "boundary", dir, "BOUNDARY", boundary_listener, policy);
    std::vector<std::unique_ptr<nf::Child>> relays;
    std::set<pid_t> pids{::getpid(), boundary->pid};
    for (std::size_t i = 0; i < count; ++i) {
        relays.push_back(nf::spawn(worker, "relay", dir, trust[i].relay_id, *listeners[i], policy));
        nf::require(pids.insert(relays.back()->pid).second, "distinct exec relay PID");
    }
    nf::pass("client, boundary, and every relay use distinct processes");
    const RelayEndpoint entry{ipv6 ? "::1" : "127.0.0.1", listeners.front()->port, "R1"};
    aegis::protocol::Cell unknown{};
    unknown.header.protocol_version = aegis::protocol::hybrid_protocol_version;
    unknown.header.message_type = MessageType::relay_data;
    unknown.header.circuit_id = 8000; unknown.header.sequence_number = 1;
    unknown.payload.assign(33, 0); // valid data framing, no authenticated circuit
    send_cell(entry, unknown);
    relays.front()->dispatch(static_cast<unsigned>(MessageType::relay_data), false, 0);
    nf::pass("unestablished data rejected by actual native dispatch");

    client::NativeClientEstablishedCircuit circuit;
    nf::require(establish_authenticated_native_client_circuit(entry, credentials,
            credentials.session_id, credentials.initiator_id, credentials.initiator_keys,
            credentials.direction, trust, terminal, initiator.ed.private_key,
            initiator.pq.private_key, dir.c_str(), circuit), "actual entry-only recursive hybrid establishment");
    nf::require(circuit.active() && circuit.data().hop_count() == count, "client owns full established path");
    nf::pass("real recursive CREATE/CONFIRM with distinct hop-local IDs");
    const nf::Bytes application{'N','A','T','I','V','E','-','P','R','O','C','E','S','S'};
    aegis::protocol::Cell data;
    nf::require(circuit.data().build_data(application, data), "onion data from real derived keys");
    auto tampered = data; tampered.payload.back() ^= 1;
    send_cell(entry, tampered);
    relays.front()->dispatch(static_cast<unsigned>(MessageType::relay_data), false, 1);
    send_cell(entry, data);
    for (std::size_t i = 0; i < count; ++i) {
        const auto event = relays[i]->dispatch(static_cast<unsigned>(MessageType::relay_data), true, 1);
        nf::require(event.circuit == 8000 + i, "data reaches mapped hop-local ID");
    }
    const auto received = boundary->next();
    nf::require(received.kind == 2 && received.ok, "authenticated boundary receives exact payload");
    nf::pass("tampered data rejected without consuming valid sequence; exact payload delivered across process chain");
    send_cell(entry, data);
    relays.front()->dispatch(static_cast<unsigned>(MessageType::relay_data), false, 1);
    nf::pass("data replay rejected");

    aegis::protocol::Cell retire;
    retire.header.protocol_version = aegis::protocol::hybrid_protocol_version;
    retire.header.message_type = MessageType::circuit_retire;
    retire.header.circuit_id = 8000;
    nf::require(circuit.data().prepare_encrypted_retirement(retire.payload,
            retire.header.sequence_number) && !circuit.active() && circuit.data().hop_count() == 0,
            "client retirement clears application keys");
    auto bad_retire = retire; bad_retire.payload.back() ^= 1;
    send_cell(entry, bad_retire);
    relays.front()->dispatch(static_cast<unsigned>(MessageType::circuit_retire), false, 1);
    send_cell(entry, retire);
    for (std::size_t i = 0; i < count; ++i) {
        auto event = relays[i]->dispatch(static_cast<unsigned>(MessageType::circuit_retire), true, 0);
        nf::require(event.circuit == 8000 + i, "retirement reaches mapped hop-local ID");
    }
    const auto closed = boundary->next();
    nf::require(closed.kind == 3 && closed.ok, "boundary closes without duplicate delivery");
    boundary->wait_success();
    nf::pass("tampered retirement rejected; recursive retirement erases every relay circuit");
    send_cell(entry, data);
    relays.front()->dispatch(static_cast<unsigned>(MessageType::relay_data), false, 0);
    send_cell(entry, retire);
    relays.front()->dispatch(static_cast<unsigned>(MessageType::circuit_retire), false, 0);
    nf::pass("post-retirement data and repeated retirement rejected");

    // Re-exec the entry with its existing durable allocation replay database.
    // Trust replay independently requires a newly signed snapshot sequence.
    relays.front().reset();
    const auto snapshot_path = dir / "R1" / "snapshot";
    SignedNativeTrustSnapshot renewed{};
    nf::Bytes renewed_wire;
    nf::require(decode_native_trust_wire(nf::read_bytes(snapshot_path), renewed), "decode saved Trust snapshot");
    ++renewed.sequence;
    nf::require(sign_native_trust_snapshot(renewed, authority.ed.private_key, authority.pq.private_key) &&
            encode_native_trust_wire(renewed, renewed_wire), "sign fresh Trust sequence for restart");
    nf::write_bytes(snapshot_path, renewed_wire);
    // Preserve the first entry log; every exec creates a fresh log exclusively.
    nf::fs::rename(dir / "R1.log", dir / "R1.first.log");
    relays.front() = nf::spawn(worker, "relay", dir, "R1", *listeners.front(), policy);
    client::NativeClientEstablishedCircuit replayed;
    nf::require(!establish_authenticated_native_client_circuit(entry, credentials,
            credentials.session_id, credentials.initiator_id, credentials.initiator_keys,
            credentials.direction, trust, terminal, initiator.ed.private_key,
            initiator.pq.private_key, dir.c_str(), replayed) && !replayed.active(),
            "retired CREATE denied after worker re-exec and managed database reopen");
    relays.front()->dispatch(static_cast<unsigned>(MessageType::circuit_create), false, 0);
    nf::pass("durable circuit replay protection survives entry-process restart");
    std::ofstream(dir / "RESULT") << "PASS " << label << "\n";
    nf::pass("SCENARIO " + label);
}

int main(int argc, char** argv) {
    ::umask(0077); ::signal(SIGPIPE, SIG_IGN); ::alarm(240);
    try {
        nf::require(argc == 4 && ::geteuid() != 0, "usage: test WORKER ROOT STORAGE_POLICY (unprivileged)");
        const nf::fs::path worker = nf::fs::canonical(argv[1]);
        const nf::fs::path root = nf::fs::canonical(argv[2]);
        for (std::size_t count : {std::size_t{3}, std::size_t{4}})
            for (bool ipv6 : {false, true})
                for (bool returning : {false, true})
                    scenario(root, worker, argv[3], count, ipv6, returning);
        std::cout << "NATIVE MULTI-PROCESS HANDLER INTEGRATION: 8 SCENARIOS PASS\n"
                     "PRODUCTION STARTUP INTERLOCK: RETAINED\n"
                     "LIVE DEPLOYMENT: NOT ACTIVATED\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "FAIL: " << e.what() << std::endl; return 1;
    }
}
