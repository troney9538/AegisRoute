#include <aegis/control/native_boundary_session.hpp>

#include <array>
#include <chrono>
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <thread>
#include <vector>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

using namespace aegis::control;
using namespace std::chrono_literals;

using Session = NativeBoundarySession;
using Result = NativeBoundarySessionResult;
using Direction = NativeRecordDirection;
using Clock = Session::Clock;

static unsigned assertions = 0;

static void require(bool condition, const char* message)
{
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        std::exit(EXIT_FAILURE);
    }

    ++assertions;
    std::cout << "PASS: " << message << '\n';
}

static aegis::crypto::ChaCha20Poly1305Key
key(std::uint8_t seed)
{
    aegis::crypto::ChaCha20Poly1305Key result{};

    for (std::size_t i = 0; i < result.size(); ++i)
        result.data()[i] =
            static_cast<std::uint8_t>(seed + i);

    return result;
}

static std::array<int, 2> local_pair()
{
    std::array<int, 2> fd{-1, -1};

    require(
        ::socketpair(
            AF_UNIX,
            SOCK_STREAM | SOCK_CLOEXEC,
            0,
            fd.data()) == 0,
        "create local connected sockets");

    return fd;
}

// Only ephemeral loopback listeners are created.
// No operational network endpoint is contacted.

static std::array<int, 2> tcp_pair(int family)
{
    const int listener = ::socket(
        family,
        SOCK_STREAM | SOCK_CLOEXEC,
        0);

    require(listener >= 0, "create TCP listener");

    sockaddr_storage address{};
    socklen_t length = 0;

    if (family == AF_INET) {
        auto* ipv4 =
            reinterpret_cast<sockaddr_in*>(&address);

        ipv4->sin_family = AF_INET;
        ipv4->sin_port = 0;
        ipv4->sin_addr.s_addr = htonl(INADDR_LOOPBACK);

        length = sizeof(sockaddr_in);
    } else {
        auto* ipv6 =
            reinterpret_cast<sockaddr_in6*>(&address);

        ipv6->sin6_family = AF_INET6;
        ipv6->sin6_port = 0;
        ipv6->sin6_addr = in6addr_loopback;

        length = sizeof(sockaddr_in6);

        const int enabled = 1;

        require(
            ::setsockopt(
                listener,
                IPPROTO_IPV6,
                IPV6_V6ONLY,
                &enabled,
                sizeof(enabled)) == 0,
            "enforce IPv6-only listener");
    }

    require(
        ::bind(
            listener,
            reinterpret_cast<sockaddr*>(&address),
            length) == 0,
        "bind ephemeral loopback endpoint");

    require(
        ::listen(listener, 1) == 0,
        "listen on loopback");

    require(
        ::getsockname(
            listener,
            reinterpret_cast<sockaddr*>(&address),
            &length) == 0,
        "resolve assigned ephemeral port");

    const int client = ::socket(
        family,
        SOCK_STREAM | SOCK_CLOEXEC,
        0);

    require(client >= 0, "create TCP client");

    require(
        ::connect(
            client,
            reinterpret_cast<sockaddr*>(&address),
            length) == 0,
        "connect loopback TCP client");

    const int server = ::accept4(
        listener, nullptr, nullptr, SOCK_CLOEXEC);

    require(server >= 0, "accept TCP connection");

    ::close(listener);

    return {client, server};
}

static void test_tcp(int family)
{
    auto fd = tcp_pair(family);

    const auto expiry = Clock::now() + 10s;

    Session relay(
        fd[0], key(17), key(81),
        Direction::relay_to_boundary,
        expiry,
        [] { return true; });

    Session boundary(
        fd[1], key(81), key(17),
        Direction::boundary_to_relay,
        expiry,
        [] { return true; });

    require(
        relay.active() && boundary.active(),
        "both managed TCP sessions active");

    std::vector<std::uint8_t> output{};

    for (unsigned i = 0; i < 16; ++i) {
        std::vector<std::uint8_t> message(
            128 + i,
            static_cast<std::uint8_t>(i + 1));

        require(
            relay.send_record(message) == Result::success,
            "send protected TCP record");

        require(
            boundary.receive_record(output) ==
                Result::success &&
            output == message,
            "authenticate TCP record");

        message[0] ^= 0xFF;

        require(
            boundary.send_record(message) ==
                Result::success,
            "send protected return record");

        require(
            relay.receive_record(output) ==
                Result::success &&
            output == message,
            "authenticate TCP return record");
    }

    relay.revoke();

    require(
        !relay.active(),
        "revoked TCP session inactive");

    require(
        relay.terminal_reason() == Result::revoked,
        "explicit revocation retained");

    require(
        boundary.receive_record(output, 500ms) ==
            Result::transport_failure,
        "peer observes revoked connection closure");

    require(
        output.empty() && !boundary.active(),
        "peer failure clears output and retires keys");
}

static void test_expired_construction()
{
    auto fd = local_pair();

    Session session(
        fd[0], key(17), key(81),
        Direction::relay_to_boundary,
        Clock::now() - 1ms,
        [] { return true; });

    require(
        !session.active(),
        "reject already-expired session");

    require(
        session.terminal_reason() == Result::expired,
        "expired construction records reason");

    ::close(fd[1]);
}

static void test_expiry_during_receive()
{
    auto fd = local_pair();

    Session session(
        fd[0], key(17), key(81),
        Direction::relay_to_boundary,
        Clock::now() + 150ms,
        [] { return true; });

    std::vector<std::uint8_t> output{9, 9};

    const auto start = Clock::now();

    const auto result =
        session.receive_record(output, 5s);

    // The underlying millisecond deadline can expire
    // just before the absolute session expiry.
    require(
        result == Result::expired ||
        result == Result::transport_failure,
        "session deadline bounds blocked receive");

    require(
        Clock::now() - start < 2s,
        "receive cannot use full requested timeout");

    require(
        output.empty() && !session.active(),
        "deadline failure clears output and closes");

    ::close(fd[1]);
}

static void test_policy_revocation()
{
    auto fd = local_pair();

    bool authorized = true;

    Session session(
        fd[0], key(17), key(81),
        Direction::relay_to_boundary,
        Clock::now() + 10s,
        [&] { return authorized; });

    require(
        session.active(),
        "initial policy authorization accepted");

    authorized = false;

    const std::array<std::uint8_t, 3> message{1, 2, 3};

    require(
        session.send_record(message) == Result::revoked,
        "policy withdrawal prevents next send");

    std::array<std::uint8_t, 64> raw{};

    require(
        ::recv(
            fd[1], raw.data(), raw.size(),
            MSG_DONTWAIT) == 0,
        "revoked sender emits no record bytes");

    authorized = true;

    require(
        !session.active(),
        "restored policy cannot resurrect retired session");

    require(
        session.send_record(message) == Result::revoked,
        "retired session cannot reuse traffic keys");

    session.close();

    require(
        session.terminal_reason() == Result::revoked,
        "later close preserves original failure reason");

    ::close(fd[1]);
}

static void test_post_receive_policy()
{
    auto fd = local_pair();

    unsigned checks = 0;

    Session receiver(
        fd[1], key(81), key(17),
        Direction::boundary_to_relay,
        Clock::now() + 10s,
        [&] {
            ++checks;
            return checks <= 2;
        });

    NativeBoundaryTransport sender(
        fd[0], key(17), key(81),
        Direction::relay_to_boundary);

    const std::array<std::uint8_t, 4> message{
        1, 2, 3, 4
    };

    require(
        sender.send_record(message) ==
            NativeTransportResult::success,
        "queue authentic encrypted record");

    std::vector<std::uint8_t> output{9};

    require(
        receiver.receive_record(output) ==
            Result::revoked,
        "post-decryption authorization rejects delivery");

    require(
        output.empty(),
        "revoked plaintext is not released");

    require(
        !receiver.active(),
        "post-decryption denial retires session");
}

static void test_missing_policy()
{
    auto fd = local_pair();

    Session session(
        fd[0], key(17), key(81),
        Direction::relay_to_boundary,
        Clock::now() + 10s,
        {});

    require(
        !session.active(),
        "missing authorization callback fails closed");

    require(
        session.terminal_reason() ==
            Result::authorization_failed,
        "missing callback records authorization failure");

    ::close(fd[1]);
}

static void test_throwing_policy()
{
    auto fd = local_pair();

    Session session(
        fd[0], key(17), key(81),
        Direction::relay_to_boundary,
        Clock::now() + 10s,
        []() -> bool {
            throw std::runtime_error("test policy failure");
        });

    require(
        !session.active(),
        "policy exception fails closed");

    require(
        session.terminal_reason() ==
            Result::authorization_failed,
        "policy exception records failure");

    ::close(fd[1]);
}

static void test_invalid_timeout()
{
    auto fd = local_pair();

    Session session(
        fd[0], key(17), key(81),
        Direction::relay_to_boundary,
        Clock::now() + 10s,
        [] { return true; });

    std::vector<std::uint8_t> output{9};

    require(
        session.receive_record(output, 0ms) ==
            Result::invalid_argument,
        "reject zero operation timeout");

    require(
        output.empty() && !session.active(),
        "invalid timeout closes and clears output");

    ::close(fd[1]);
}

static void test_independent_sessions()
{
    auto first = local_pair();
    auto second = local_pair();

    const auto expiry = Clock::now() + 10s;

    Session affected(
        first[0], key(17), key(81),
        Direction::relay_to_boundary,
        expiry,
        [] { return true; });

    Session healthy(
        second[0], key(31), key(99),
        Direction::relay_to_boundary,
        expiry,
        [] { return true; });

    Session healthy_peer(
        second[1], key(99), key(31),
        Direction::boundary_to_relay,
        expiry,
        [] { return true; });

    affected.revoke();

    require(
        !affected.active(),
        "affected session revoked");

    require(
        healthy.active() && healthy_peer.active(),
        "independent session remains active");

    const std::array<std::uint8_t, 3> message{7, 8, 9};

    require(
        healthy.send_record(message) == Result::success,
        "independent session continues sending");

    std::vector<std::uint8_t> output{};

    require(
        healthy_peer.receive_record(output) ==
            Result::success &&
        output ==
            std::vector<std::uint8_t>{7, 8, 9},
        "independent session continues authentic delivery");

    ::close(first[1]);
}

int main()
{
    std::cout << "=== IPv4 TCP ===\n";
    test_tcp(AF_INET);

    std::cout << "=== IPv6 TCP ===\n";
    test_tcp(AF_INET6);

    std::cout << "=== SESSION SECURITY ===\n";

    test_expired_construction();
    test_expiry_during_receive();
    test_policy_revocation();
    test_post_receive_policy();
    test_missing_policy();
    test_throwing_policy();
    test_invalid_timeout();
    test_independent_sessions();

    std::cout
        << "NATIVE SESSION ASSERTIONS: "
        << assertions << '/'
        << assertions << " PASS\n";

    return EXIT_SUCCESS;
}
