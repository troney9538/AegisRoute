#pragma once

#include <aegis/control/native_boundary_peer_driver.hpp>

#include <atomic>
#include <chrono>
#include <future>
#include <stdexcept>
#include <thread>
#include <vector>

#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

namespace aegis::control::test {

inline void boundary_require(
    bool condition,
    const char* description)
{
    if (!condition)
        throw std::runtime_error(description);
}

class BoundaryTestSocket final {
public:
    explicit BoundaryTestSocket(int fd) noexcept
        : fd_(fd)
    {}

    BoundaryTestSocket(const BoundaryTestSocket&) = delete;

    BoundaryTestSocket& operator=(
        const BoundaryTestSocket&) = delete;

    ~BoundaryTestSocket()
    {
        if (fd_ >= 0)
            ::close(fd_);
    }

    int get() const noexcept
    {
        return fd_;
    }

    int release() noexcept
    {
        return std::exchange(fd_, -1);
    }

private:
    int fd_;
};

inline void exercise_native_boundary_mutual_authentication(
    int family,
    const NativeBoundaryPeerParameters& parameters,
    const crypto::Ed25519PrivateKey& relay_ed25519,
    const crypto::MlDsa65PrivateKey& relay_ml_dsa,
    const crypto::Ed25519PrivateKey& boundary_ed25519,
    const crypto::MlDsa65PrivateKey& boundary_ml_dsa,
    std::uint64_t wall_now,
    bool expect_success = true)
{
    using Clock = std::chrono::steady_clock;
    using Session = NativeBoundarySession;
    using Bytes = std::vector<std::uint8_t>;

    using namespace std::chrono_literals;

    BoundaryTestSocket listener(
        ::socket(family, SOCK_STREAM | SOCK_CLOEXEC, 0));

    boundary_require(
        listener.get() >= 0,
        "create mutual authentication listener");

    sockaddr_storage address{};
    socklen_t length{};

    if (family == AF_INET) {
        auto* a =
            reinterpret_cast<sockaddr_in*>(&address);

        a->sin_family = AF_INET;
        a->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        length = sizeof(*a);

    } else {
        boundary_require(
            family == AF_INET6,
            "supported TCP address family");

        auto* a =
            reinterpret_cast<sockaddr_in6*>(&address);

        a->sin6_family = AF_INET6;
        a->sin6_addr = in6addr_loopback;
        length = sizeof(*a);

        int only = 1;

        boundary_require(
            ::setsockopt(
                listener.get(),
                IPPROTO_IPV6,
                IPV6_V6ONLY,
                &only,
                sizeof(only)) == 0,
            "enforce IPv6-only mutual authentication");
    }

    boundary_require(
        ::bind(
            listener.get(),
            reinterpret_cast<sockaddr*>(&address),
            length) == 0,
        "bind mutual authentication listener");

    boundary_require(
        ::listen(listener.get(), 1) == 0,
        "listen for authenticated relay");

    boundary_require(
        ::getsockname(
            listener.get(),
            reinterpret_cast<sockaddr*>(&address),
            &length) == 0,
        "resolve mutual authentication endpoint");

    BoundaryTestSocket relay_socket(
        ::socket(family, SOCK_STREAM | SOCK_CLOEXEC, 0));

    boundary_require(
        relay_socket.get() >= 0,
        "create relay TCP socket");

    boundary_require(
        ::connect(
            relay_socket.get(),
            reinterpret_cast<sockaddr*>(&address),
            length) == 0,
        "connect relay TCP socket");

    BoundaryTestSocket boundary_socket(
        ::accept4(
            listener.get(),
            nullptr,
            nullptr,
            SOCK_CLOEXEC));

    boundary_require(
        boundary_socket.get() >= 0,
        "accept boundary TCP socket");

    std::atomic<bool> authorized{true};

    const auto authorization = [&]() {
        return authorized.load(
            std::memory_order_acquire);
    };

    const auto started = Clock::now();

    const auto wall_clock = [=]() -> std::uint64_t {
        return wall_now +
            std::chrono::duration_cast<
                std::chrono::seconds>(
                    Clock::now() - started).count();
    };

    const auto expiry = started + 20s;

    NativeBoundaryRelayDriver relay(
        relay_socket.release());

    NativeBoundaryPeerDriver boundary(
        boundary_socket.release());

    NativeBoundaryRelayHybridExchange exchange{};

    auto receiving = std::async(
        std::launch::async,
        [&]() {
            return boundary.establish(
                parameters,
                boundary_ed25519,
                boundary_ml_dsa,
                wall_clock,
                expiry,
                authorization);
        });

    auto relay_session = relay.establish(
        parameters.handshake,

        [&](const NativeBoundaryChallenge& challenge,
            Bytes& output) {

            return exchange.begin(
                challenge, output);
        },

        [&](const NativeBoundaryChallenge& challenge,
            std::span<const std::uint8_t> sent,
            std::span<const std::uint8_t> received,
            NativeBoundaryRelayExchange& output) {

            return exchange.finish(
                parameters.handshake,
                challenge,
                sent,
                received,
                relay_ed25519,
                relay_ml_dsa,
                wall_clock(),
                output);
        },

        wall_clock,
        expiry,
        authorization);

    auto boundary_session = receiving.get();

    if (!expect_success) {
        boundary_require(
            !relay_session && !boundary_session,
            "invalid identity must not activate either session");

        return;
    }

    boundary_require(
        relay_session && boundary_session,
        "both peers complete mutual hybrid authentication");

    boundary_require(
        relay_session->active() &&
        boundary_session->active(),
        "both negotiated sessions active");

    Bytes received{};

    for (unsigned i = 0; i < 32; ++i) {
        Bytes payload(
            4096,
            static_cast<std::uint8_t>(i));

        boundary_require(
            relay_session->send_record(payload) ==
                Session::Result::success,
            "send negotiated relay record");

        boundary_require(
            boundary_session->receive_record(received) ==
                Session::Result::success &&
            received == payload,
            "authenticate negotiated relay record");

        payload[0] ^= 0xff;

        boundary_require(
            boundary_session->send_record(payload) ==
                Session::Result::success,
            "send negotiated reverse-direction record");

        boundary_require(
            relay_session->receive_record(received) ==
                Session::Result::success &&
            received == payload,
            "authenticate negotiated reverse-direction record");
    }

    authorized.store(
        false,
        std::memory_order_release);

    boundary_require(
        !relay_session->active() &&
        !boundary_session->active(),
        "revocation retires both negotiated sessions");

    boundary_require(
        relay_session->send_record(Bytes{1}) !=
            Session::Result::success,
        "revoked session cannot send records");
}

} // namespace aegis::control::test
