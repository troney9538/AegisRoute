#pragma once

#include <cerrno>
#include <cstdint>
#include <cstring>
#include <iostream>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

namespace aegis::relay {

[[nodiscard]] inline int create_tcp_listener(
    const int family,
    const std::uint16_t port,
    const int backlog = 16)
{
    if ((family != AF_INET && family != AF_INET6) ||
        port == 0 ||
        backlog < 1) {
        return -1;
    }

    const int fd = ::socket(family, SOCK_STREAM, 0);

    if (fd < 0) {
        return -1;
    }

    const int reuse_address{1};

    if (::setsockopt(
            fd,
            SOL_SOCKET,
            SO_REUSEADDR,
            &reuse_address,
            sizeof(reuse_address)) < 0) {

        ::close(fd);
        return -1;
    }

    if (family == AF_INET6) {
        const int ipv6_only{1};

        if (::setsockopt(
                fd,
                IPPROTO_IPV6,
                IPV6_V6ONLY,
                &ipv6_only,
                sizeof(ipv6_only)) < 0) {

            ::close(fd);
            return -1;
        }
    }

    sockaddr_storage address{};
    socklen_t address_length{0};

    if (family == AF_INET) {
        sockaddr_in ipv4{};
        ipv4.sin_family = AF_INET;
        ipv4.sin_addr.s_addr = htonl(INADDR_ANY);
        ipv4.sin_port = htons(port);

        std::memcpy(
            &address,
            &ipv4,
            sizeof(ipv4));

        address_length = sizeof(ipv4);
    }
    else {
        sockaddr_in6 ipv6{};
        ipv6.sin6_family = AF_INET6;
        ipv6.sin6_addr = in6addr_any;
        ipv6.sin6_port = htons(port);

        std::memcpy(
            &address,
            &ipv6,
            sizeof(ipv6));

        address_length = sizeof(ipv6);
    }

    if (::bind(
            fd,
            reinterpret_cast<const sockaddr*>(&address),
            address_length) < 0) {

        ::close(fd);
        return -1;
    }

    if (::listen(fd, backlog) < 0) {
        ::close(fd);
        return -1;
    }

    return fd;
}

} // namespace aegis::relay
