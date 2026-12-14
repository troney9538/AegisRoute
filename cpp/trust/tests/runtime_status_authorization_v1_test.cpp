#include <aegis/trust/runtime_status_authorization_v1.hpp>

#include <iostream>
#include <optional>
#include <sys/socket.h>
#include <unistd.h>

using aegis::trust::RuntimeStatusAuthorizationV1;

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

    const RuntimeStatusAuthorizationV1 authorized{uid_t{10001}};
    const RuntimeStatusAuthorizationV1 disabled{std::nullopt};
    const RuntimeStatusAuthorizationV1 invalid{
        static_cast<uid_t>(-1)
    };

    check(authorized.permits_uid(uid_t{10001}),
          "Expected runtime UID permitted");

    check(!authorized.permits_uid(uid_t{1000}),
          "Developer UID rejected");

    check(!authorized.permits_uid(uid_t{0}),
          "Root UID rejected");

    check(!authorized.permits_uid(std::nullopt),
          "Missing peer UID rejected");

    check(!disabled.permits_uid(uid_t{10001}),
          "Unconfigured policy rejects access");

    check(!invalid.permits_uid(uid_t{10001}),
          "Invalid configured UID rejected");

    check(!authorized.permits_uid(static_cast<uid_t>(-1)),
          "Invalid peer UID rejected");

    check(!authorized.permits_socket(-1),
          "Invalid socket rejected");

    int sockets[2]{-1, -1};

    if (::socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) != 0)
        return 2;

    const uid_t current_uid = ::geteuid();

    const RuntimeStatusAuthorizationV1 current{current_uid};

    check(current.permits_socket(sockets[0]),
          "Authenticated current UID permitted");

    const RuntimeStatusAuthorizationV1 other{
        current_uid == 10001 ? uid_t{1000} : uid_t{10001}
    };

    check(!other.permits_socket(sockets[0]),
          "Different authenticated UID rejected");

    ::close(sockets[0]);
    ::close(sockets[1]);

    std::cout << "\nResults: "
              << passed << " passed, "
              << failed << " failed\n";

    return failed == 0 ? 0 : 1;
}
