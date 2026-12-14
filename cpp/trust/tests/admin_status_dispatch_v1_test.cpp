#include <aegis/trust/admin_status_dispatch_v1.hpp>

#include <array>
#include <chrono>
#include <cstdint>
#include <iostream>
#include <optional>
#include <sys/socket.h>
#include <unistd.h>

using namespace aegis::trust;
using namespace std::chrono_literals;

namespace {

struct SocketPair {
    int fd[2]{-1, -1};

    SocketPair()
    {
        if (::socketpair(AF_UNIX, SOCK_STREAM, 0, fd) != 0) {
            fd[0] = -1;
            fd[1] = -1;
        }
    }

    ~SocketPair()
    {
        for (int value : fd) {
            if (value >= 0)
                ::close(value);
        }
    }

    SocketPair(const SocketPair&) = delete;
    SocketPair& operator=(const SocketPair&) = delete;

    bool valid() const
    {
        return fd[0] >= 0 && fd[1] >= 0;
    }
};

using Header = std::array<std::uint8_t, 12>;

Header request(std::uint8_t operation, std::uint32_t length)
{
    return {
        0x41, 0x47, 0x54, 0x31,
        0x01, operation, 0, 0,
        static_cast<std::uint8_t>(length >> 24),
        static_cast<std::uint8_t>(length >> 16),
        static_cast<std::uint8_t>(length >> 8),
        static_cast<std::uint8_t>(length)
    };
}

bool send_bytes(int fd, const void* data, std::size_t size)
{
    const auto* bytes = static_cast<const std::uint8_t*>(data);
    std::size_t sent = 0;

    while (sent < size) {
        const auto count = ::send(
            fd, bytes + sent, size - sent, MSG_NOSIGNAL
        );

        if (count <= 0)
            return false;

        sent += static_cast<std::size_t>(count);
    }

    return true;
}

} // namespace

int main()
{
    int passed = 0;
    int failed = 0;

    auto check = [&](bool condition, const char* name) {
        std::cout << (condition ? "PASS: " : "FAIL: ")
                  << name << '\n';

        if (condition)
            ++passed;
        else
            ++failed;
    };

    const RuntimeStatusAuthorizationV1 authorized{::geteuid()};
    const RuntimeStatusAuthorizationV1 disabled{std::nullopt};
    const RuntimeStatusAuthorizationV1 unauthorized{
        ::geteuid() == uid_t{10001} ? uid_t{1000} : uid_t{10001}
    };

    {
        SocketPair sockets;
        if (!sockets.valid())
            return 2;

        const auto header = request(1, 0);

        check(send_bytes(
                  sockets.fd[0], header.data(), header.size()
              ), "Send status request");

        const auto result = dispatch_admin_status_v1(
            sockets.fd[1], authorized, 500ms
        );

        check(result.result ==
                  AdminDispatchResultV1::status_accepted &&
              result.read_result ==
                  AdminReadResultV1::success,
              "Authenticated status accepted");
    }

    {
        SocketPair sockets;
        if (!sockets.valid())
            return 2;

        const auto header = request(2, 1);
        const std::uint8_t payload = 0x42;

        check(send_bytes(
                  sockets.fd[0], header.data(), header.size()
              ) &&
              send_bytes(sockets.fd[0], &payload, 1),
              "Send credential mutation request");

        const auto result = dispatch_admin_status_v1(
            sockets.fd[1], authorized, 500ms
        );

        check(result.result ==
                  AdminDispatchResultV1::mutation_disabled,
              "Credential mutation disabled");
    }

    {
        SocketPair sockets;
        if (!sockets.valid())
            return 2;

        auto header = request(1, 0);
        header[0] = 0;

        check(send_bytes(
                  sockets.fd[0], header.data(), header.size()
              ), "Send malformed request");

        const auto result = dispatch_admin_status_v1(
            sockets.fd[1], authorized, 500ms
        );

        check(result.result ==
                  AdminDispatchResultV1::read_failed &&
              result.read_result ==
                  AdminReadResultV1::invalid_frame,
              "Malformed request rejected");
    }

    {
        SocketPair sockets;
        if (!sockets.valid())
            return 2;

        ::shutdown(sockets.fd[0], SHUT_WR);

        const auto result = dispatch_admin_status_v1(
            sockets.fd[1], authorized, 500ms
        );

        check(result.result ==
                  AdminDispatchResultV1::read_failed &&
              result.read_result ==
                  AdminReadResultV1::disconnected,
              "Disconnected client rejected");
    }

    {
        const auto result = dispatch_admin_status_v1(-1, authorized, 100ms);

        check(result.result ==
                  AdminDispatchResultV1::authentication_failed,
              "Invalid socket authentication rejected");
    }


    // Unauthorized peers must be rejected before request reads.
    {
        SocketPair sockets;
        if (!sockets.valid())
            return 2;

        const auto header = request(1, 0);

        check(send_bytes(
                  sockets.fd[0], header.data(), header.size()
              ), "Send unauthorized status request");

        const auto result = dispatch_admin_status_v1(
            sockets.fd[1], unauthorized, 100ms
        );

        check(result.result ==
                  AdminDispatchResultV1::authentication_failed,
              "Unauthorized status rejected");

        // Confirm the rejected request was not consumed.
        std::uint8_t first_byte = 0;
        const auto count = ::recv(
            sockets.fd[1], &first_byte, 1,
            MSG_PEEK | MSG_DONTWAIT
        );

        check(count == 1 && first_byte == 0x41,
              "Unauthorized request bytes remain unread");
    }

    // Missing authorization configuration must fail closed.
    {
        SocketPair sockets;
        if (!sockets.valid())
            return 2;

        const auto result = dispatch_admin_status_v1(
            sockets.fd[1], disabled, 100ms
        );

        check(result.result ==
                  AdminDispatchResultV1::authentication_failed,
              "Unconfigured runtime policy rejected");
    }

    // Unauthorized peers cannot reach mutation dispatch.
    {
        SocketPair sockets;
        if (!sockets.valid())
            return 2;

        const auto header = request(2, 1);
        const std::uint8_t payload = 0x42;

        check(send_bytes(
                  sockets.fd[0], header.data(), header.size()
              ) &&
              send_bytes(sockets.fd[0], &payload, 1),
              "Send unauthorized mutation request");

        const auto result = dispatch_admin_status_v1(
            sockets.fd[1], unauthorized, 100ms
        );

        check(result.result ==
                  AdminDispatchResultV1::authentication_failed,
              "Unauthorized mutation rejected before dispatch");
    }

    std::cout << "\nResults: "
              << passed << " passed, "
              << failed << " failed\n";

    return failed == 0 ? 0 : 1;
}
