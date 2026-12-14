#include <openssl/rand.h>
#include "circuit_state.hpp"

#include <chrono>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <type_traits>

#include <sys/socket.h>
#include <unistd.h>

using namespace aegis::relay;
using namespace aegis::control;
using namespace std::chrono_literals;

static unsigned passed{};

static void require(bool value, const char* description)
{
    if (!value)
        throw std::runtime_error(description);

    ++passed;

    std::cout << "PASS: " << description << '\n';
}

static std::unique_ptr<NativeBoundarySession>
make_session(bool& authorized)
{
    int sockets[2]{};

    if (::socketpair(
            AF_UNIX,
            SOCK_STREAM | SOCK_CLOEXEC,
            0,
            sockets) != 0) {
        throw std::runtime_error("socketpair");
    }

    // Keep the peer descriptor alive through the test.
    // This fixture exercises ownership, not authentication.
    struct Peer {
        int fd;
        ~Peer() { ::close(fd); }
    };

    auto peer = std::make_shared<Peer>(sockets[1]);

    aegis::crypto::ChaCha20Poly1305Key send{};
    aegis::crypto::ChaCha20Poly1305Key receive{};

    if (RAND_bytes(send.data(), send.size()) != 1 ||
        RAND_bytes(receive.data(), receive.size()) != 1) {
        ::close(sockets[0]);
        throw std::runtime_error("random keys");
    }

    return std::make_unique<NativeBoundarySession>(
        sockets[0],
        std::move(send),
        std::move(receive),
        NativeRecordDirection::relay_to_boundary,
        NativeBoundarySession::Clock::now() + 10s,
        [&authorized, peer] {
            return authorized;
        });
}

int main()
{
    try {
        bool authorized = true;

        static_assert(
            !std::is_copy_constructible_v<CircuitState>);

        static_assert(
            std::is_move_constructible_v<CircuitState>);

        SignedNativeTerminalAuthorization terminal{};

        terminal.binding.circuit_id = 41001;

        CircuitState state{};
        state.circuit_id = 41001;

        require(
            state.active_native_boundary_session() == nullptr,
            "uninitialized circuit has no boundary session");

        require(
            !state.attach_native_boundary_session(
                terminal, make_session(authorized)),
            "unestablished circuit rejects boundary session");

        state.established = true;
        state.handshake_state = HandshakeState::established;

        require(
            !state.attach_native_boundary_session(
                terminal, make_session(authorized)),
            "intermediate circuit rejects boundary session");

        state.native_terminal_authorization = terminal;

        require(
            !state.attach_native_boundary_session(
                terminal, nullptr),
            "terminal rejects missing session");

        auto wrong = terminal;
        wrong.binding.circuit_id++;

        require(
            !state.attach_native_boundary_session(
                wrong, make_session(authorized)),
            "terminal rejects cross-circuit session binding");

        wrong = terminal;
        wrong.signature.ed25519[0] ^= 1;

        require(
            !state.attach_native_boundary_session(
                wrong, make_session(authorized)),
            "terminal rejects changed authorization signature");


        wrong = terminal;
        wrong.binding.boundary_address = "127.0.0.2";

        require(
            !state.attach_native_boundary_session(
                wrong, make_session(authorized)),
            "terminal rejects changed boundary address");

        wrong = terminal;
        wrong.binding.boundary_port++;

        require(
            !state.attach_native_boundary_session(
                wrong, make_session(authorized)),
            "terminal rejects changed boundary port");

        wrong = terminal;
        wrong.binding.inventory_generation++;

        require(
            !state.attach_native_boundary_session(
                wrong, make_session(authorized)),
            "terminal rejects changed inventory generation");

        wrong = terminal;

        wrong.binding.direction =
            terminal.binding.direction ==
                ExtensionGrantDirection::outbound
            ? ExtensionGrantDirection::return_path
            : ExtensionGrantDirection::outbound;

        require(
            !state.attach_native_boundary_session(
                wrong, make_session(authorized)),
            "terminal rejects changed circuit direction");

        wrong = terminal;
        wrong.binding.expires_at_unix_seconds++;

        require(
            !state.attach_native_boundary_session(
                wrong, make_session(authorized)),
            "terminal rejects changed authorization expiration");

        wrong = terminal;
        wrong.binding.boundary_instance_id =
            "incorrect-boundary-instance";

        require(
            !state.attach_native_boundary_session(
                wrong, make_session(authorized)),
            "terminal rejects changed boundary instance");

        wrong = terminal;
        wrong.signature.ml_dsa_65[0] ^= 1;

        require(
            !state.attach_native_boundary_session(
                wrong, make_session(authorized)),
            "terminal rejects changed post-quantum signature");

        authorized = false;

        require(
            !state.attach_native_boundary_session(
                terminal, make_session(authorized)),
            "terminal rejects revoked session");

        authorized = true;

        require(
            state.attach_native_boundary_session(
                terminal, make_session(authorized)),
            "established terminal accepts owned session");

        require(
            state.active_native_boundary_session() != nullptr,
            "terminal exposes active owned session");

        require(
            !state.attach_native_boundary_session(
                terminal, make_session(authorized)),
            "terminal rejects session replacement");

        require(
            !state.begin_extension(),
            "terminal cannot become intermediate relay");

        CircuitStateTable table{};

        require(
            table.insert(std::move(state)),
            "circuit table accepts move-owned session");

        auto* retained = table.find(41001);

        require(
            retained &&
            retained->active_native_boundary_session(),
            "circuit table retains session ownership");

        authorized = false;

        require(
            retained->active_native_boundary_session() == nullptr,
            "revocation retires circuit-owned session");

        authorized = true;

        require(
            !retained->attach_native_boundary_session(
                terminal, make_session(authorized)),
            "revoked circuit cannot silently reconnect");

        retained->retire_native_boundary_session();

        require(
            table.erase(41001),
            "terminal circuit retirement releases ownership");

        require(
            table.size() == 0,
            "retired terminal circuit removed");

        std::cout << "Passed: " << passed << '\n';
        std::cout << "Failed: 0\n";

        return 0;

    } catch (const std::exception& error) {
        std::cerr << "FAIL: " << error.what() << '\n';
        return 1;
    }
}
