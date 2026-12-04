#include "native_credential_ipc_test.hpp"
#include "native_hybrid_flow_fixture.hpp"

int main(int argc, char** argv)
{
    using namespace aegis;
    using namespace control;
    using namespace control::credential_ipc_detail;
    using namespace client::credential_fixture;

    ::alarm(20);
    if (argc != 3)
        return 2;

    // These private keys are created after exec. This process receives no
    // Controller private signing keys, either over IPC or bootstrap.
    crypto::Ed25519KeyPair identity_ed{};
    crypto::MlDsa65KeyPair identity_pq{};
    if (!crypto::ed25519_generate_key_pair(identity_ed) ||
        !crypto::ml_dsa_65_generate_key_pair(identity_pq))
        return 3;

    Fd bootstrap{100};
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds{10};
    std::vector<std::uint8_t> public_wire{};
    append_public(public_wire, identity_ed.public_key);
    append_public(public_wire, identity_pq.public_key);
    std::vector<std::uint8_t> config{};
    if (!send_frame(100, 4, public_wire, deadline) ||
        !read_frame(
            100, 5, max_native_credential_wire_size, deadline, config))
        return 4;

    auto bytes = std::span<const std::uint8_t>(config);
    crypto::HybridPublicKeys allocation_keys{}, grant_keys{};
    NativeCredentialSet prototype{};
    if (!take_public(bytes, allocation_keys.ed25519) ||
        !take_public(bytes, allocation_keys.ml_dsa_65) ||
        !take_public(bytes, grant_keys.ed25519) ||
        !take_public(bytes, grant_keys.ml_dsa_65) ||
        !decode_native_credential_wire(bytes, prototype))
        return 5;

    const crypto::HybridPublicKeys own_keys{
        identity_ed.public_key, identity_pq.public_key
    };
    if (!same_native_credential_keys(prototype.initiator_keys, own_keys))
        return 6;

    // Approved topology arrives through the independent trusted fixture
    // bootstrap, not through the credential request/response socket.
    std::vector<NativeRelayTrustContext> trusted{};
    for (const auto& hop : prototype.intermediates) {
        NativeRelayTrustContext trust{};
        const auto& binding = hop.allocation.expected_binding;
        trust.issuer_key_id = binding.issuer_key_id;
        trust.relay_id = binding.relay_id;
        trust.relay_instance_id = binding.relay_instance_id;
        trust.inventory_generation = binding.inventory_generation;
        trust.allocation_issuer_keys = allocation_keys;
        trust.grant_issuer_keys = grant_keys;
        trusted.push_back(std::move(trust));
    }

    NativeTerminalTrustContext terminal{};
    const auto& binding = prototype.terminal.binding;
    terminal.relay.issuer_key_id = binding.issuer_key_id;
    terminal.relay.relay_id = binding.relay_id;
    terminal.relay.relay_instance_id = binding.relay_instance_id;
    terminal.relay.inventory_generation = binding.inventory_generation;
    terminal.relay.allocation_issuer_keys = allocation_keys;
    terminal.relay.grant_issuer_keys = grant_keys;
    terminal.boundary = binding.boundary;
    terminal.boundary_id = binding.boundary_id;
    terminal.boundary_instance_id = binding.boundary_instance_id;
    terminal.boundary_address = binding.boundary_address;
    terminal.boundary_port = binding.boundary_port;
    trusted.push_back(terminal.relay);

    if (!verify_native_credential_set(
            prototype, prototype.session_id, prototype.initiator_id,
            own_keys, prototype.direction, trusted, terminal,
            native_credential_time()))
        return 7;

    ::close(bootstrap.value);
    bootstrap.value = -1;

    Fd connection{::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0)};
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    const std::string path = argv[1];
    const std::string mode = argv[2];
    if (path.size() >= sizeof(address.sun_path))
        return 8;
    std::memcpy(address.sun_path, path.c_str(), path.size() + 1);
    if (connection.value < 0 ||
        ::connect(connection.value,
                  reinterpret_cast<sockaddr*>(&address),
                  sizeof(address)) != 0)
        return 9;

    NativeCredentialIpcSession session{};
    session.authorized_uid = ::geteuid();
    session.session_id = prototype.session_id;
    session.initiator_id = prototype.initiator_id;
    session.initiator_keys = own_keys;
    session.direction = prototype.direction;
    if (mode == "wrong-session")
        session.session_id += "-unauthorized";

    crypto::Ed25519KeyPair wrong_ed{};
    crypto::MlDsa65KeyPair wrong_pq{};
    if (mode == "wrong-key" &&
        (!crypto::ed25519_generate_key_pair(wrong_ed) ||
         !crypto::ml_dsa_65_generate_key_pair(wrong_pq)))
        return 10;

    const auto server_uid = mode == "wrong-server-uid"
        ? static_cast<uid_t>(::geteuid() + 1) : ::geteuid();
    NativeCredentialSet received{};
    const bool accepted = request_selected_native_credentials(
        connection.value, server_uid, session, trusted, terminal,
        mode == "wrong-key" ? wrong_ed.private_key : identity_ed.private_key,
        mode == "wrong-key" ? wrong_pq.private_key : identity_pq.private_key,
        received);

    if (accepted != (mode == "valid"))
        return 11;

    if (accepted) {
        for (unsigned attack = 0; attack <= 4; ++attack) {
            if (!client::hybrid_flow_fixture::exercise(
                    received, trusted, terminal,
                    identity_ed.private_key, identity_pq.private_key,
                    attack))
                return 30 + static_cast<int>(attack);
        }

        std::vector<client::NativeClientHopPlan> plan{};
        if (!client::build_native_credential_plan(
                received, prototype.session_id, prototype.initiator_id,
                own_keys, prototype.direction, trusted, terminal,
                native_credential_time(), plan))
            return 12;

        const std::vector<std::uint8_t> request{0x41, 0x47, 2, 9};
        std::vector<std::uint8_t> admission{};
        if (!client::build_native_credential_admission(
                received, prototype.session_id, prototype.initiator_id,
                own_keys, prototype.direction, trusted, terminal,
                plan.size() - 1, request,
                identity_ed.private_key, identity_pq.private_key,
                native_credential_time(), admission))
            return 13;

        std::vector<std::uint8_t> inner_admission{};
        std::array<std::uint8_t, 32> session_reference{};
        if (!verify_native_session_admission(
                admission, trusted.back(), plan.back().circuit_id,
                native_credential_time(),
                inner_admission, session_reference))
            return 15;

        NativeTerminalAdmission verified{};
        if (!verify_native_terminal_admission(
                inner_admission, terminal, plan.back().circuit_id,
                prototype.direction, prototype.initiator_id, own_keys,
                native_credential_time(), verified))
            return 14;

        std::cout << "IPC CLIENT: signed delivery, mapped plan, "
                     "and terminal admission verified\n";
    } else {
        std::cout << "IPC CLIENT: expected rejection: " << mode << '\n';
    }
    return 0;
}
