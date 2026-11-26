#include "tcp_endpoint.hpp"

#include <arpa/inet.h>

#include <cstdlib>
#include <iostream>
#include <string_view>

namespace {

void require(bool condition, const char* message)
{
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        std::exit(EXIT_FAILURE);
    }

    std::cout << "PASS: " << message << '\n';
}

void expect_valid(
    std::string_view text,
    int expected_family,
    unsigned short expected_port)
{
    aegis::relay::TcpEndpoint endpoint{};

    require(
        aegis::relay::parse_tcp_endpoint(text, endpoint),
        "Valid endpoint accepted");

    require(
        endpoint.family == expected_family,
        "Correct address family");

    const auto* address =
        reinterpret_cast<const sockaddr*>(
            &endpoint.address);

    require(
        address->sa_family == expected_family,
        "Stored socket family matches");

    if (expected_family == AF_INET) {
        const auto* ipv4 =
            reinterpret_cast<const sockaddr_in*>(
                &endpoint.address);

        require(
            endpoint.length == sizeof(sockaddr_in),
            "Correct IPv4 socket length");

        require(
            ntohs(ipv4->sin_port) == expected_port,
            "Correct IPv4 port");
    }
    else {
        const auto* ipv6 =
            reinterpret_cast<const sockaddr_in6*>(
                &endpoint.address);

        require(
            endpoint.length == sizeof(sockaddr_in6),
            "Correct IPv6 socket length");

        require(
            ntohs(ipv6->sin6_port) == expected_port,
            "Correct IPv6 port");
    }
}

void expect_invalid(std::string_view text)
{
    aegis::relay::TcpEndpoint endpoint{};

    endpoint.family = 12345;
    endpoint.length = 77;

    require(
        !aegis::relay::parse_tcp_endpoint(
            text,
            endpoint),
        "Invalid endpoint rejected");

    require(
        endpoint.family == 12345 &&
        endpoint.length == 77,
        "Failed parse preserves previous endpoint");
}

} // namespace

int main()
{
    std::cout << "=== VALID IPV4 ENDPOINTS ===\n";

    expect_valid("127.0.0.1:7000", AF_INET, 7000);
    expect_valid("10.60.60.10:7000", AF_INET, 7000);
    expect_valid("0.0.0.0:1", AF_INET, 1);
    expect_valid("192.0.2.10:65535", AF_INET, 65535);

    std::cout << "\n=== VALID IPV6 ENDPOINTS ===\n";

    expect_valid("[::1]:7000", AF_INET6, 7000);
    expect_valid(
        "[fd86:60ae:8e6a:60::10]:7000",
        AF_INET6,
        7000);
    expect_valid("[::]:1", AF_INET6, 1);
    expect_valid("[2001:db8::1]:65535", AF_INET6, 65535);

    std::cout << "\n=== INVALID ENDPOINTS ===\n";

    expect_invalid("");
    expect_invalid("127.0.0.1");
    expect_invalid("127.0.0.1:");
    expect_invalid(":7000");
    expect_invalid("127.0.0.1:0");
    expect_invalid("127.0.0.1:65536");
    expect_invalid("127.0.0.1:-1");
    expect_invalid("127.0.0.1:abc");
    expect_invalid("127.0.0.1:7000extra");
    expect_invalid("127.0.0.1:7000:8000");
    expect_invalid("hostname:7000");

    expect_invalid("::1:7000");
    expect_invalid("[::1]");
    expect_invalid("[::1]:");
    expect_invalid("[::1]:0");
    expect_invalid("[::1]:65536");
    expect_invalid("[::1]:abc");
    expect_invalid("[::1:7000");
    expect_invalid("[]:7000");
    expect_invalid("[invalid]:7000");
    expect_invalid("[fe80::1%eth0]:7000");
    expect_invalid("[::1]:7000:8000");
    expect_invalid("[127.0.0.1]:7000");

    std::cout
        << "\nPASS: All TCP endpoint parser tests\n";

    return EXIT_SUCCESS;
}
