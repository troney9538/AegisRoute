#include "tcp_connect.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstdint>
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

sockaddr_in6 loopback_address(std::uint16_t port)
{
    sockaddr_in6 address{};
    address.sin6_family = AF_INET6;
    address.sin6_port = htons(port);

    require(
        ::inet_pton(
            AF_INET6,
            "::1",
            &address.sin6_addr) == 1,
        "IPv6 loopback address initialized");

    return address;
}

} // namespace

int main()
{
    const int listener =
        ::socket(AF_INET6, SOCK_STREAM, 0);

    require(listener >= 0, "IPv6 listener created");

    const int ipv6_only = 1;

    require(
        ::setsockopt(
            listener,
            IPPROTO_IPV6,
            IPV6_V6ONLY,
            &ipv6_only,
            sizeof(ipv6_only)) == 0,
        "IPv6-only listener configured");

    sockaddr_in6 address = loopback_address(0);

    require(
        ::bind(
            listener,
            reinterpret_cast<sockaddr*>(&address),
            sizeof(address)) == 0,
        "IPv6 listener bound");

    require(
        ::listen(listener, 1) == 0,
        "IPv6 listener started");

    socklen_t length = sizeof(address);

    require(
        ::getsockname(
            listener,
            reinterpret_cast<sockaddr*>(&address),
            &length) == 0,
        "IPv6 listener port retrieved");

    const int client =
        ::socket(AF_INET6, SOCK_STREAM, 0);

    require(client >= 0, "IPv6 client created");

    require(
        aegis::relay::connect_with_timeout(
            client,
            address,
            1000),
        "IPv6 loopback connection succeeds");

    const int flags = ::fcntl(client, F_GETFL, 0);

    require(
        flags >= 0 && (flags & O_NONBLOCK) == 0,
        "IPv6 client blocking mode restored");

    const int accepted =
        ::accept(listener, nullptr, nullptr);

    require(accepted >= 0, "IPv6 connection accepted");

    ::close(accepted);
    ::close(client);

    const std::uint16_t closed_port =
        ntohs(address.sin6_port);

    ::close(listener);

    const int refused_socket =
        ::socket(AF_INET6, SOCK_STREAM, 0);

    require(
        refused_socket >= 0,
        "IPv6 refused-connection socket created");

    require(
        !aegis::relay::connect_with_timeout(
            refused_socket,
            loopback_address(closed_port),
            1000),
        "Closed IPv6 port rejected");

    const int refused_flags =
        ::fcntl(refused_socket, F_GETFL, 0);

    require(
        refused_flags >= 0 &&
        (refused_flags & O_NONBLOCK) == 0,
        "IPv6 refused connection restores blocking mode");

    ::close(refused_socket);

    std::cout << "PASS: IPv6 TCP connection regression test\n";

    return EXIT_SUCCESS;
}
