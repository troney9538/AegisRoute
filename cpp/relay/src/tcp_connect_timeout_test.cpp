#include "tcp_connect.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <iostream>

extern "C" int __wrap_connect(
    int,
    const sockaddr*,
    socklen_t)
{
    errno = EINPROGRESS;
    return -1;
}

static int poll_call_count = 0;

extern "C" int __wrap_poll(
    pollfd*,
    nfds_t,
    int timeout)
{
    ++poll_call_count;

    if (poll_call_count == 1) {
        errno = EINTR;
        return -1;
    }

    if (timeout > 0) {
        ::usleep(
            static_cast<useconds_t>(timeout) * 1000);
    }

    return 0;
}

int main()
{
    const int socket_fd =
        ::socket(AF_INET, SOCK_STREAM, 0);

    if (socket_fd < 0) {
        std::cerr << "FAIL: socket creation\n";
        return EXIT_FAILURE;
    }

    sockaddr_in destination{};
    destination.sin_family = AF_INET;
    destination.sin_port = htons(7000);

    ::inet_pton(
        AF_INET,
        "127.0.0.1",
        &destination.sin_addr);

    const auto start =
        std::chrono::steady_clock::now();

    const bool connected =
        aegis::relay::connect_with_timeout(
            socket_fd,
            destination,
            100);

    const auto elapsed =
        std::chrono::duration_cast<
            std::chrono::milliseconds>(
            std::chrono::steady_clock::now() -
            start).count();

    const int flags =
        ::fcntl(socket_fd, F_GETFL, 0);

    ::close(socket_fd);

    if (poll_call_count < 2) {
        std::cerr
            << "FAIL: interrupted poll was not retried\n";
        return EXIT_FAILURE;
    }

    if (connected) {
        std::cerr
            << "FAIL: simulated timeout accepted\n";
        return EXIT_FAILURE;
    }

    if (elapsed < 90 || elapsed > 1000) {
        std::cerr
            << "FAIL: unexpected timeout duration: "
            << elapsed
            << " ms\n";
        return EXIT_FAILURE;
    }

    if (flags < 0 || (flags & O_NONBLOCK) != 0) {
        std::cerr
            << "FAIL: blocking mode not restored\n";
        return EXIT_FAILURE;
    }

    std::cout
        << "PASS: simulated connection times out\n"
        << "PASS: elapsed time = "
        << elapsed
        << " ms\n"
        << "PASS: blocking mode restored\n";

    return EXIT_SUCCESS;
}
