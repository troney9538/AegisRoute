#include <aegis/trust/unix_peer_credentials_v1.hpp>
#include <aegis/trust/admin_authorization_v1.hpp>

#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <iostream>
#include <optional>

using namespace aegis::trust;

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

    int pair[2] = {-1, -1};

    if (::socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0) {
        std::cerr << "Failed to create Unix socket pair\n";
        return 2;
    }

    const auto identity =
        authenticate_unix_peer_v1(pair[0]);

    check(identity.has_value(),
          "Connected Unix peer authenticated");

    if (identity) {
        check(identity->pid == ::getpid(),
              "Peer PID matches process");

        check(identity->uid == ::getuid(),
              "Peer UID matches process");

        check(identity->gid == ::getgid(),
              "Peer GID matches process");
    }

    check(!authenticate_unix_peer_v1(-1).has_value(),
          "Negative descriptor rejected");

    check(!authenticate_unix_peer_v1(999999).has_value(),
          "Invalid descriptor rejected");

    int regular_file = ::open("/dev/null", O_RDONLY);

    if (regular_file < 0)
        return 2;

    check(!authenticate_unix_peer_v1(regular_file).has_value(),
          "Regular file rejected");

    ::close(regular_file);

    int tcp = ::socket(AF_INET, SOCK_STREAM, 0);

    if (tcp < 0)
        return 2;

    check(!authenticate_unix_peer_v1(tcp).has_value(),
          "TCP socket rejected");

    ::close(tcp);

    int unconnected = ::socket(AF_UNIX, SOCK_STREAM, 0);

    if (unconnected < 0)
        return 2;

    check(!authenticate_unix_peer_v1(unconnected).has_value(),
          "Unconnected Unix socket rejected");

    ::close(unconnected);

    AdminAuthorizationV1 authorized(::getuid());

    const std::optional<uid_t> verified_uid =
        identity
            ? std::optional<uid_t>(identity->uid)
            : std::nullopt;

    check(
        authorized.permits(
            verified_uid,
            AdminOperationV1::install_credential
        ),
        "Matching authenticated UID authorized"
    );

    AdminAuthorizationV1 denied(std::nullopt);

    check(
        !denied.permits(
            verified_uid,
            AdminOperationV1::install_credential
        ),
        "Unconfigured administrator denied"
    );

    check(
        !authorized.permits(
            std::nullopt,
            AdminOperationV1::install_credential
        ),
        "Missing peer identity denied"
    );

    check(
        !authorized.permits(
            std::optional<uid_t>(
                static_cast<uid_t>(-1)
            ),
            AdminOperationV1::install_credential
        ),
        "Invalid UID sentinel denied"
    );

    ::close(pair[0]);
    ::close(pair[1]);

    std::cout << "\nRESULT: "
              << passed << " passed, "
              << failed << " failed\n";

    return failed == 0 && passed == 13 ? 0 : 1;
}
