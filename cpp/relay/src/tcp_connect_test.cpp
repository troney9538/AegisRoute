#include "tcp_connect.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstdlib>
#include <iostream>

namespace {

void require(bool condition, const char* message)
{
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        std::exit(EXIT_FAILURE);
    }

    std::cout << "PASS: " << message << '\n';
}

sockaddr_in loopback_address(std::uint16_t port)
{
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(port);

    require(
        ::inet_pton(
            AF_INET,
            "127.0.0.1",
            &address.sin_addr) == 1,
        "loopback address initialized");

    return address;
}

} // namespace

int main()
{
    const int listener =
        ::socket(AF_INET, SOCK_STREAM, 0);

    require(listener >= 0, "listener socket created");

    sockaddr_in address = loopback_address(0);

    require(
        ::bind(
            listener,
            reinterpret_cast<sockaddr*>(&address),
            sizeof(address)) == 0,
        "listener bound to localhost");

    require(
        ::listen(listener, 1) == 0,
        "listener started");

    socklen_t length = sizeof(address);

    require(
        ::getsockname(
            listener,
            reinterpret_cast<sockaddr*>(&address),
            &length) == 0,
        "listener port retrieved");

    const int client =
        ::socket(AF_INET, SOCK_STREAM, 0);

    require(client >= 0, "client socket created");

    int connection_error = -1;
    require(
        aegis::relay::connect_with_timeout(
            client, address, 1000, &connection_error),
        "localhost connection succeeds");
    require(connection_error == 0, "successful connection clears error output");

    const int flags = ::fcntl(client, F_GETFL, 0);

    require(
        flags >= 0 && (flags & O_NONBLOCK) == 0,
        "original blocking mode restored");

    const int accepted =
        ::accept(listener, nullptr, nullptr);

    require(accepted >= 0, "connection accepted");

    ::close(accepted);
    ::close(client);

    const std::uint16_t closed_port =
        ntohs(address.sin_port);

    ::close(listener);

    const int refused_socket =
        ::socket(AF_INET, SOCK_STREAM, 0);

    require(
        refused_socket >= 0,
        "refused-connection socket created");

    require(
        !aegis::relay::connect_with_timeout(
            refused_socket,
            loopback_address(closed_port),
            1000, &connection_error),
        "closed localhost port is rejected");
    require(connection_error == ECONNREFUSED, "asynchronous refusal preserves SO_ERROR");

    const int invalid_socket =
        ::socket(AF_INET, SOCK_STREAM, 0);

    require(
        invalid_socket >= 0,
        "invalid-timeout socket created");

    require(
        !aegis::relay::connect_with_timeout(
            invalid_socket,
            loopback_address(closed_port),
            0, &connection_error),
        "zero timeout is rejected");
    require(connection_error == EINVAL, "invalid timeout reports EINVAL");

    ::close(invalid_socket);

    require(
        !aegis::relay::connect_with_timeout(
            -1,
            loopback_address(closed_port),
            1000, &connection_error),
        "invalid socket descriptor is rejected");
    require(connection_error == EBADF, "invalid descriptor reports EBADF");

    const int second_listener =
        ::socket(AF_INET, SOCK_STREAM, 0);

    require(
        second_listener >= 0,
        "second listener created");

    sockaddr_in second_address =
        loopback_address(0);

    require(
        ::bind(
            second_listener,
            reinterpret_cast<sockaddr*>(&second_address),
            sizeof(second_address)) == 0,
        "second listener bound");

    require(
        ::listen(second_listener, 1) == 0,
        "second listener started");

    socklen_t second_length =
        sizeof(second_address);

    require(
        ::getsockname(
            second_listener,
            reinterpret_cast<sockaddr*>(&second_address),
            &second_length) == 0,
        "second listener port retrieved");

    const int nonblocking_client =
        ::socket(AF_INET, SOCK_STREAM, 0);

    require(
        nonblocking_client >= 0,
        "nonblocking client created");

    const int original_flags =
        ::fcntl(nonblocking_client, F_GETFL, 0);

    require(
        original_flags >= 0,
        "original socket flags retrieved");

    require(
        ::fcntl(
            nonblocking_client,
            F_SETFL,
            original_flags | O_NONBLOCK) == 0,
        "nonblocking mode enabled");

    require(
        aegis::relay::connect_with_timeout(
            nonblocking_client,
            second_address,
            1000),
        "nonblocking localhost connection succeeds");

    const int resulting_flags =
        ::fcntl(nonblocking_client, F_GETFL, 0);

    require(
        resulting_flags >= 0 &&
        (resulting_flags & O_NONBLOCK) != 0,
        "original nonblocking mode preserved");

    const int second_accepted =
        ::accept(second_listener, nullptr, nullptr);

    require(
        second_accepted >= 0,
        "second connection accepted");

    ::close(second_accepted);
    ::close(nonblocking_client);
    ::close(second_listener);

    const int refused_flags =
        ::fcntl(refused_socket, F_GETFL, 0);

    require(
        refused_flags >= 0 &&
        (refused_flags & O_NONBLOCK) == 0,
        "refused connection restores blocking mode");

    ::close(refused_socket);

    const int nonblocking_refused =
        ::socket(AF_INET, SOCK_STREAM, 0);

    require(
        nonblocking_refused >= 0,
        "nonblocking refused socket created");

    const int refused_original_flags =
        ::fcntl(nonblocking_refused, F_GETFL, 0);

    require(
        refused_original_flags >= 0,
        "refused socket flags retrieved");

    require(
        ::fcntl(
            nonblocking_refused,
            F_SETFL,
            refused_original_flags | O_NONBLOCK) == 0,
        "refused socket set nonblocking");

    require(
        !aegis::relay::connect_with_timeout(
            nonblocking_refused,
            loopback_address(closed_port),
            1000),
        "nonblocking refused connection rejected");

    const int refused_result_flags =
        ::fcntl(nonblocking_refused, F_GETFL, 0);

    require(
        refused_result_flags >= 0 &&
        (refused_result_flags & O_NONBLOCK) != 0,
        "nonblocking mode preserved after refusal");

    ::close(nonblocking_refused);

    std::cout
        << "TCP connection helper tests: PASS\n";

    return EXIT_SUCCESS;
}
