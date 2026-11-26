#include <aegis/trust/unix_peer_credentials_v1.hpp>
#include <aegis/trust/admin_authorization_v1.hpp>

#include <csignal>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <iostream>
#include <optional>
#include <string>

using namespace aegis::trust;

class FileDescriptorGuard final {
public:
    explicit FileDescriptorGuard(int fd = -1) noexcept
        : fd_(fd) {}

    FileDescriptorGuard(const FileDescriptorGuard&) = delete;
    FileDescriptorGuard& operator=(const FileDescriptorGuard&) = delete;

    ~FileDescriptorGuard() noexcept
    {
        if (fd_ >= 0)
            ::close(fd_);
    }

    int get() const noexcept
    {
        return fd_;
    }

    void reset(int fd = -1) noexcept
    {
        if (fd_ >= 0)
            ::close(fd_);

        fd_ = fd;
    }

    int release() noexcept
    {
        const int result = fd_;
        fd_ = -1;
        return result;
    }

private:
    int fd_;
};

class ChildProcessGuard final {
public:
    explicit ChildProcessGuard(pid_t pid) noexcept
        : pid_(pid) {}

    ChildProcessGuard(const ChildProcessGuard&) = delete;
    ChildProcessGuard& operator=(const ChildProcessGuard&) = delete;

    ~ChildProcessGuard() noexcept
    {
        if (pid_ <= 0)
            return;

        ::kill(pid_, SIGKILL);

        int status = 0;
        while (::waitpid(pid_, &status, 0) < 0 && errno == EINTR) {
        }
    }

    void release() noexcept
    {
        pid_ = -1;
    }

private:
    pid_t pid_;
};

int main(int argc, char** argv)
{
    if (argc != 2)
        return 2;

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

    const std::string path = argv[1];

    struct sigaction ignore_sigpipe{};
    ignore_sigpipe.sa_handler = SIG_IGN;
    if (::sigemptyset(&ignore_sigpipe.sa_mask) != 0)
        return 2;
    if (::sigaction(SIGPIPE, &ignore_sigpipe, nullptr) != 0)
        return 2;

    sockaddr_un address{};
    address.sun_family = AF_UNIX;

    if (path.size() >= sizeof(address.sun_path))
        return 2;

    std::memcpy(
        address.sun_path,
        path.c_str(),
        path.size() + 1
    );

    FileDescriptorGuard listener(::socket(AF_UNIX, SOCK_STREAM, 0));

    if (listener.get() < 0)
        return 2;

    if (::bind(
            listener.get(),
            reinterpret_cast<sockaddr*>(&address),
            sizeof(address)
        ) != 0)
        return 2;

    if (::listen(listener.get(), 1) != 0)
        return 2;

    int ready[2];

    if (::pipe(ready) != 0)
        return 2;

    FileDescriptorGuard ready_read(ready[0]);
    FileDescriptorGuard ready_write(ready[1]);

    pid_t child = ::fork();

    if (child < 0)
        return 2;

    if (child == 0) {
        ready_write.reset();
        listener.reset();

        char signal = 0;

        if (::read(ready_read.get(), &signal, 1) != 1)
            _exit(3);

        ready_read.reset();

        FileDescriptorGuard client(
            ::socket(AF_UNIX, SOCK_STREAM, 0)
        );

        if (client.get() < 0)
            _exit(4);

        if (::connect(
                client.get(),
                reinterpret_cast<sockaddr*>(&address),
                sizeof(address)
            ) != 0)
            _exit(5);

        char acknowledgment = 0;

        if (::read(client.get(), &acknowledgment, 1) != 1)
            _exit(6);

        client.reset();
        _exit(0);
    }

    ChildProcessGuard child_guard(child);

    ready_read.reset();

    char signal = 'R';

    if (::write(ready_write.get(), &signal, 1) != 1)
        return 2;

    ready_write.reset();

    FileDescriptorGuard accepted(
        ::accept(listener.get(), nullptr, nullptr)
    );

    if (accepted.get() < 0)
        return 2;

    const auto identity =
        authenticate_unix_peer_v1(accepted.get());

    check(
        identity.has_value(),
        "Accepted socket authenticates peer"
    );

    if (identity) {
        check(
            identity->pid == child,
            "Kernel PID matches child process"
        );

        check(
            identity->uid == ::getuid(),
            "Kernel UID matches expected client UID"
        );

        check(
            identity->gid == ::getgid(),
            "Kernel GID matches expected client GID"
        );
    }

    AdminAuthorizationV1 authorized(::getuid());

    check(
        authorized.permits(
            identity
                ? std::optional<uid_t>(identity->uid)
                : std::nullopt,
            AdminOperationV1::install_credential
        ),
        "Authenticated peer accepted by matching policy"
    );

    AdminAuthorizationV1 denied(std::nullopt);

    check(
        !denied.permits(
            identity
                ? std::optional<uid_t>(identity->uid)
                : std::nullopt,
            AdminOperationV1::install_credential
        ),
        "Unconfigured administrator denied"
    );

    char acknowledgment = 'A';

    if (::send(
            accepted.get(),
            &acknowledgment,
            1,
            MSG_NOSIGNAL
        ) != 1)
        return 2;

    accepted.reset();
    listener.reset();

    int status = 0;
    pid_t waited = -1;

    do {
        waited = ::waitpid(child, &status, 0);
    } while (waited < 0 && errno == EINTR);

    if (waited != child)
        return 2;

    child_guard.release();

    check(
        WIFEXITED(status) && WEXITSTATUS(status) == 0,
        "Client completed successfully"
    );

    ::unlink(path.c_str());

    std::cout << "\nRESULT: "
              << passed << " passed, "
              << failed << " failed\n";

    return failed == 0 && passed == 7 ? 0 : 1;
}
