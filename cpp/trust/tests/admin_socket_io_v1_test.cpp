#include <aegis/trust/admin_socket_io_v1.hpp>

#include <array>
#include <chrono>
#include <cstdint>
#include <iostream>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace aegis::trust;
using namespace std::chrono_literals;

namespace {

using Bytes = std::vector<std::uint8_t>;

Bytes frame(
    std::uint8_t operation,
    std::uint32_t length
)
{
    return {
        0x41, 0x47, 0x54, 0x31,
        0x01, operation, 0x00, 0x00,
        static_cast<std::uint8_t>(length >> 24),
        static_cast<std::uint8_t>(length >> 16),
        static_cast<std::uint8_t>(length >> 8),
        static_cast<std::uint8_t>(length)
    };
}

bool send_all(int fd, const Bytes& bytes)
{
    std::size_t offset = 0;

    while (offset < bytes.size()) {
        const auto count = ::send(
            fd,
            bytes.data() + offset,
            bytes.size() - offset,
            MSG_NOSIGNAL
        );

        if (count <= 0)
            return false;

        offset += static_cast<std::size_t>(count);
    }

    return true;
}

struct SocketPair {
    int fds[2]{-1, -1};

    SocketPair()
    {
        if (::socketpair(
            AF_UNIX, SOCK_STREAM, 0, fds
        ) != 0) {
            fds[0] = -1;
            fds[1] = -1;
        }
    }

    ~SocketPair()
    {
        for (int fd : fds) {
            if (fd >= 0)
                ::close(fd);
        }
    }

    SocketPair(const SocketPair&) = delete;
    SocketPair& operator=(const SocketPair&) = delete;

    bool valid() const
    {
        return fds[0] >= 0 && fds[1] >= 0;
    }
};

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

    {
        SocketPair sockets;
        if (!sockets.valid())
            return 2;

        const auto request = frame(1, 0);
        check(send_all(sockets.fds[0], request),
              "Send status request");

        AdminRequestFrameV1 output;
        check(read_admin_request_v1(
                  sockets.fds[1], output, 500ms
              ) == AdminReadResultV1::success,
              "Read status request");

        check(output.header.operation ==
                  AdminRequestTypeV1::status &&
              output.payload.empty(),
              "Status request fields");
    }

    {
        SocketPair sockets;
        if (!sockets.valid())
            return 2;

        auto request = frame(2, 3);
        request.insert(
            request.end(), {0x10, 0x20, 0x30}
        );

        std::thread sender([&] {
            for (auto byte : request) {
                const Bytes part{byte};
                if (!send_all(sockets.fds[0], part))
                    return;

                std::this_thread::sleep_for(2ms);
            }
        });

        AdminRequestFrameV1 output;
        const auto result = read_admin_request_v1(
            sockets.fds[1], output, 1000ms
        );

        sender.join();

        check(result == AdminReadResultV1::success &&
              output.payload ==
                  Bytes({0x10, 0x20, 0x30}),
              "Fragmented request reassembled");
    }

    {
        SocketPair sockets;
        if (!sockets.valid())
            return 2;

        auto request = frame(1, 0);
        request[0] = 0;

        check(send_all(sockets.fds[0], request),
              "Send invalid frame");

        AdminRequestFrameV1 output;
        check(read_admin_request_v1(
                  sockets.fds[1], output, 500ms
              ) == AdminReadResultV1::invalid_frame,
              "Invalid frame rejected");
    }

    {
        SocketPair sockets;
        if (!sockets.valid())
            return 2;

        auto request = frame(2, 5);
        request.insert(request.end(), {1, 2});

        check(send_all(sockets.fds[0], request),
              "Send partial payload");

        ::shutdown(sockets.fds[0], SHUT_WR);

        AdminRequestFrameV1 output;
        check(read_admin_request_v1(
                  sockets.fds[1], output, 500ms
              ) == AdminReadResultV1::disconnected,
              "Truncated payload rejected");
    }

    {
        SocketPair sockets;
        if (!sockets.valid())
            return 2;

        AdminRequestFrameV1 output;
        check(read_admin_request_v1(
                  sockets.fds[1], output, 30ms
              ) == AdminReadResultV1::timeout,
              "Silent client timed out");
    }

    {
        SocketPair sockets;
        if (!sockets.valid())
            return 2;

        auto request = frame(2, 65537);

        check(send_all(sockets.fds[0], request),
              "Send oversized header");

        AdminRequestFrameV1 output;
        check(read_admin_request_v1(
                  sockets.fds[1], output, 500ms
              ) == AdminReadResultV1::invalid_frame,
              "Oversized payload rejected before read");
    }

    {
        SocketPair sockets;
        if (!sockets.valid())
            return 2;

        auto request = frame(2, 65536);
        request.insert(
            request.end(), 65536, 0x5A
        );

        std::thread sender([&] {
            send_all(sockets.fds[0], request);
        });

        AdminRequestFrameV1 output;
        const auto result = read_admin_request_v1(
            sockets.fds[1], output, 3000ms
        );

        sender.join();

        check(result == AdminReadResultV1::success &&
              output.payload.size() == 65536 &&
              output.payload.front() == 0x5A &&
              output.payload.back() == 0x5A,
              "Maximum-size payload accepted");
    }

    std::cout << "\nResults: "
              << passed << " passed, "
              << failed << " failed\n";

    return failed == 0 ? 0 : 1;
}
