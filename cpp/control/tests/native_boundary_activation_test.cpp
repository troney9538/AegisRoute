#include <aegis/control/native_boundary_activation.hpp>

#include <chrono>
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <type_traits>

#include <sys/socket.h>
#include <unistd.h>

namespace {

using namespace aegis::control;
using Activation = NativeBoundaryActivation;
using Clock = Activation::Clock;

unsigned checks = 0;

void require(bool condition, const char* description)
{
    ++checks;

    if (!condition) {
        std::cerr << "FAIL: " << description << '\n';
        std::exit(EXIT_FAILURE);
    }

    std::cout << "PASS: " << description << '\n';
}

struct SocketPair {
    int fd[2]{-1, -1};

    SocketPair()
    {
        require(
            ::socketpair(
                AF_UNIX, SOCK_STREAM, 0, fd) == 0,
            "Connected test sockets created");
    }

    ~SocketPair()
    {
        for (const int value : fd) {
            if (value >= 0)
                static_cast<void>(::close(value));
        }
    }

    int transfer()
    {
        return std::exchange(fd[0], -1);
    }

    bool peer_closed() const
    {
        unsigned char byte{};
        return ::recv(
            fd[1], &byte, 1, MSG_DONTWAIT) == 0;
    }
};

void premature_activation()
{
    SocketPair sockets;
    Activation activation(sockets.transfer());

    require(
        activation.phase() ==
            NativeBoundaryHandshakePhase::idle,
        "Connection begins unauthenticated");

    auto session = activation.activate(
        Clock::now() + std::chrono::minutes{1},
        [] { return true; });

    require(!session, "Idle handshake cannot activate");
    require(sockets.peer_closed(), "Rejected socket closed");

    require(
        activation.handshake_socket() == -1,
        "Rejected descriptor ownership released");

    require(
        !activation.begin(),
        "Closed activation cannot restart");
}

void challenge_only_activation()
{
    SocketPair sockets;
    Activation activation(sockets.transfer());

    require(
        activation.begin().has_value(),
        "Fresh challenge issued");

    require(
        activation.phase() ==
            NativeBoundaryHandshakePhase::challenged,
        "Handshake remains challenged");

    auto session = activation.activate(
        Clock::now() + std::chrono::minutes{1},
        [] { return true; });

    require(!session, "Challenge alone cannot activate");
    require(sockets.peer_closed(), "Premature activation closes peer");
}

void out_of_order_confirmation()
{
    SocketPair sockets;
    Activation activation(sockets.transfer());

    require(
        activation.begin().has_value(),
        "Challenge issued for ordering test");

    NativeBoundaryConfirmation proof{};
    NativeBoundaryConfirmation output{};

    require(
        !activation.confirm_relay(proof, output),
        "Confirmation before authentication rejected");

    require(
        sockets.peer_closed(),
        "Invalid confirmation closes connection");
}

void out_of_order_acknowledgment()
{
    SocketPair sockets;
    Activation activation(sockets.transfer());

    NativeBoundaryConfirmation acknowledgment{};

    require(
        !activation.finish(acknowledgment),
        "Acknowledgment before authentication rejected");

    require(
        sockets.peer_closed(),
        "Invalid acknowledgment closes connection");
}

void duplicate_challenge()
{
    SocketPair sockets;
    Activation activation(sockets.transfer());

    require(
        activation.begin().has_value(),
        "First challenge succeeds");

    require(
        !activation.begin(),
        "Second challenge rejected");

    require(
        sockets.peer_closed(),
        "Duplicate challenge closes connection");
}

void destruction_cleanup()
{
    SocketPair sockets;

    {
        Activation activation(sockets.transfer());

        require(
            activation.begin().has_value(),
            "Challenge before destruction");
    }

    require(
        sockets.peer_closed(),
        "Destructor closes unfinished handshake");
}

void invalid_socket()
{
    Activation activation(-1);

    require(
        !activation.begin(),
        "Invalid descriptor cannot begin");

    require(
        activation.phase() ==
            NativeBoundaryHandshakePhase::closed,
        "Invalid descriptor is terminal");
}

} // namespace

int main()
{
    static_assert(
        !std::is_copy_constructible_v<Activation>);

    static_assert(
        !std::is_move_constructible_v<Activation>);

    premature_activation();
    challenge_only_activation();
    out_of_order_confirmation();
    out_of_order_acknowledgment();
    duplicate_challenge();
    destruction_cleanup();
    invalid_socket();

    std::cout
        << "NATIVE ACTIVATION ASSERTIONS: "
        << checks << "/" << checks << " PASS\n";

    return EXIT_SUCCESS;
}
