#include <aegis/trust/admin_status_response_v1.hpp>

#include <array>
#include <chrono>
#include <cstdint>
#include <iostream>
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

using Response = std::array<std::uint8_t, 12>;

bool receive_exact(int fd, Response& response)
{
    std::size_t received = 0;

    while (received < response.size()) {
        const auto count = ::recv(
            fd,
            response.data() + received,
            response.size() - received,
            0
        );

        if (count <= 0)
            return false;

        received += static_cast<std::size_t>(count);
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

    const Response expected_ready{
        0x41, 0x47, 0x52, 0x31,
        0x01, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00
    };

    const Response expected_disabled{
        0x41, 0x47, 0x52, 0x31,
        0x01, 0x02, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00
    };

    check(make_admin_response_v1(
              AdminResponseCodeV1::status_ready
          ) == expected_ready,
          "Status-ready frame encoding");

    check(make_admin_response_v1(
              AdminResponseCodeV1::mutation_disabled
          ) == expected_disabled,
          "Mutation-disabled frame encoding");

    {
        SocketPair sockets;
        if (!sockets.valid())
            return 2;

        const auto result = write_admin_response_v1(
            sockets.fd[0],
            AdminResponseCodeV1::status_ready,
            500ms
        );

        Response received{};

        check(result == AdminWriteResultV1::success,
              "Status response sent");

        check(receive_exact(sockets.fd[1], received) &&
              received == expected_ready,
              "Status response received intact");
    }

    {
        SocketPair sockets;
        if (!sockets.valid())
            return 2;

        const auto result = write_admin_response_v1(
            sockets.fd[0],
            AdminResponseCodeV1::mutation_disabled,
            500ms
        );

        Response received{};

        check(result == AdminWriteResultV1::success &&
              receive_exact(sockets.fd[1], received) &&
              received == expected_disabled,
              "Mutation-disabled response received");
    }

    check(write_admin_response_v1(
              -1,
              AdminResponseCodeV1::status_ready,
              500ms
          ) == AdminWriteResultV1::socket_error,
          "Invalid descriptor rejected");

    {
        SocketPair sockets;
        if (!sockets.valid())
            return 2;

        check(write_admin_response_v1(
                  sockets.fd[0],
                  AdminResponseCodeV1::status_ready,
                  0ms
              ) == AdminWriteResultV1::timeout,
              "Zero deadline rejected");
    }

    {
        SocketPair sockets;
        if (!sockets.valid())
            return 2;

        ::shutdown(sockets.fd[1], SHUT_RD);

        check(write_admin_response_v1(
                  sockets.fd[0],
                  AdminResponseCodeV1::status_ready,
                  500ms
              ) == AdminWriteResultV1::disconnected,
              "Disconnected receiver detected");
    }

    std::cout << "\nResults: "
              << passed << " passed, "
              << failed << " failed\n";

    return failed == 0 ? 0 : 1;
}
