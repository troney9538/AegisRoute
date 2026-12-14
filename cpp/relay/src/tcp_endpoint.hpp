#pragma once

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <charconv>
#include <cstdint>
#include <string>
#include <string_view>
#include <system_error>

namespace aegis::relay {

struct TcpEndpoint
{
    sockaddr_storage address{};
    socklen_t length{0};
    int family{AF_UNSPEC};
};

[[nodiscard]]
inline bool parse_tcp_endpoint(
    const std::string_view text,
    TcpEndpoint& result)
{
    std::string_view host{};
    std::string_view port_text{};

    if (text.empty()) {
        return false;
    }

    if (text.front() == '[') {
        const auto closing = text.find(']');

        if (closing == std::string_view::npos ||
            closing <= 1 ||
            closing + 1 >= text.size() ||
            text[closing + 1] != ':') {
            return false;
        }

        host = text.substr(1, closing - 1);
        port_text = text.substr(closing + 2);

        if (host.find('%') != std::string_view::npos) {
            return false;
        }
    }
    else {
        const auto separator = text.find(':');

        if (separator == std::string_view::npos ||
            separator == 0 ||
            separator + 1 >= text.size() ||
            text.find(':', separator + 1) !=
                std::string_view::npos) {
            return false;
        }

        host = text.substr(0, separator);
        port_text = text.substr(separator + 1);
    }

    unsigned int port{0};

    const auto [ptr, error] = std::from_chars(
        port_text.data(),
        port_text.data() + port_text.size(),
        port);

    if (error != std::errc{} ||
        ptr != port_text.data() + port_text.size() ||
        port == 0 ||
        port > 65535) {
        return false;
    }

    TcpEndpoint parsed{};

    const std::string host_string{host};

    if (text.front() == '[') {
        sockaddr_in6 address{};
        address.sin6_family = AF_INET6;
        address.sin6_port =
            htons(static_cast<std::uint16_t>(port));

        if (::inet_pton(
                AF_INET6,
                host_string.c_str(),
                &address.sin6_addr) != 1) {
            return false;
        }

        parsed.family = AF_INET6;
        parsed.length = sizeof(address);

        static_assert(
            sizeof(address) <= sizeof(parsed.address));

        auto* destination =
            reinterpret_cast<sockaddr_in6*>(
                &parsed.address);

        *destination = address;
    }
    else {
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_port =
            htons(static_cast<std::uint16_t>(port));

        if (::inet_pton(
                AF_INET,
                host_string.c_str(),
                &address.sin_addr) != 1) {
            return false;
        }

        parsed.family = AF_INET;
        parsed.length = sizeof(address);

        static_assert(
            sizeof(address) <= sizeof(parsed.address));

        auto* destination =
            reinterpret_cast<sockaddr_in*>(
                &parsed.address);

        *destination = address;
    }

    result = parsed;
    return true;
}

} // namespace aegis::relay
