#include <cerrno>
#include <csignal>
#include <iostream>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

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

    struct sigaction ignore_sigpipe{};
    ignore_sigpipe.sa_handler = SIG_IGN;

    if (::sigemptyset(&ignore_sigpipe.sa_mask) != 0)
        return 2;

    if (::sigaction(SIGPIPE, &ignore_sigpipe, nullptr) != 0)
        return 2;

    int pipe_fds[2] = {-1, -1};

    if (::pipe(pipe_fds) != 0)
        return 2;

    const int read_fd = pipe_fds[0];
    const int write_fd = pipe_fds[1];

    if (::close(read_fd) != 0) {
        ::close(write_fd);
        return 2;
    }

    const char byte = 'X';

    errno = 0;

    const ssize_t result = ::write(write_fd, &byte, 1);
    const int write_error = errno;

    check(
        result == -1,
        "Broken-pipe write reports failure"
    );

    check(
        result == -1 && write_error == EPIPE,
        "Broken-pipe write reports EPIPE"
    );

    check(
        ::close(write_fd) == 0,
        "Remaining pipe descriptor closed"
    );

    int sockets[2] = {-1, -1};

    if (::socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) != 0)
        return 2;

    if (::close(sockets[1]) != 0) {
        ::close(sockets[0]);
        return 2;
    }

    errno = 0;

    const ssize_t send_result = ::send(
        sockets[0],
        &byte,
        1,
        MSG_NOSIGNAL
    );

    const int send_error = errno;

    check(
        send_result == -1,
        "Disconnected socket send reports failure"
    );

    check(
        send_result == -1 && send_error == EPIPE,
        "Disconnected socket send reports EPIPE"
    );

    check(
        ::close(sockets[0]) == 0,
        "Remaining socket descriptor closed"
    );

    const pid_t child = ::fork();

    if (child < 0)
        return 2;

    if (child == 0)
        _exit(7);

    ChildProcessGuard child_guard(child);

    int child_status = 0;
    pid_t waited = -1;

    do {
        waited = ::waitpid(child, &child_status, 0);
    } while (waited < 0 && errno == EINTR);

    if (waited != child)
        return 2;

    child_guard.release();

    check(
        waited == child,
        "Unexpected child exit detected by waitpid"
    );

    check(
        WIFEXITED(child_status) &&
            WEXITSTATUS(child_status) == 7,
        "Unexpected child exit status preserved"
    );

    errno = 0;

    const pid_t second_wait =
        ::waitpid(child, nullptr, WNOHANG);

    const int second_wait_error = errno;

    check(
        second_wait == -1 && second_wait_error == ECHILD,
        "Exited child reaped without zombie"
    );

    const pid_t signal_child = ::fork();

    if (signal_child < 0)
        return 2;

    if (signal_child == 0) {
        struct sigaction default_sigterm{};
        default_sigterm.sa_handler = SIG_DFL;

        if (::sigemptyset(&default_sigterm.sa_mask) != 0)
            _exit(3);

        if (::sigaction(SIGTERM, &default_sigterm, nullptr) != 0)
            _exit(3);

        sigset_t unblocked{};

        if (::sigemptyset(&unblocked) != 0)
            _exit(3);

        if (::sigaddset(&unblocked, SIGTERM) != 0)
            _exit(3);

        if (::sigprocmask(SIG_UNBLOCK, &unblocked, nullptr) != 0)
            _exit(3);

        ::raise(SIGTERM);
        _exit(4);
    }

    ChildProcessGuard signal_child_guard(signal_child);

    int signal_status = 0;
    pid_t signal_waited = -1;

    do {
        signal_waited = ::waitpid(
            signal_child,
            &signal_status,
            0
        );
    } while (signal_waited < 0 && errno == EINTR);

    if (signal_waited != signal_child)
        return 2;

    signal_child_guard.release();

    check(
        signal_waited == signal_child,
        "Signal-terminated child detected by waitpid"
    );

    check(
        WIFSIGNALED(signal_status),
        "Child termination identified as signal"
    );

    check(
        WIFSIGNALED(signal_status) &&
            WTERMSIG(signal_status) == SIGTERM,
        "Child termination signal identified as SIGTERM"
    );

    errno = 0;

    const pid_t signal_second_wait =
        ::waitpid(signal_child, nullptr, WNOHANG);

    const int signal_second_wait_error = errno;

    check(
        signal_second_wait == -1 &&
            signal_second_wait_error == ECHILD,
        "Signal-terminated child reaped without zombie"
    );

    int cleanup_pipe[2] = {-1, -1};

    if (::pipe(cleanup_pipe) != 0)
        return 2;

    const pid_t cleanup_child = ::fork();

    if (cleanup_child < 0) {
        ::close(cleanup_pipe[0]);
        ::close(cleanup_pipe[1]);
        return 2;
    }

    if (cleanup_child == 0) {
        ::close(cleanup_pipe[1]);

        char cleanup_signal = 0;

        for (;;) {
            const ssize_t count = ::read(
                cleanup_pipe[0],
                &cleanup_signal,
                1
            );

            if (count < 0 && errno == EINTR)
                continue;

            break;
        }

        ::close(cleanup_pipe[0]);
        _exit(5);
    }

    ::close(cleanup_pipe[0]);

    {
        ChildProcessGuard cleanup_guard(cleanup_child);

        // Leaving this scope invokes the destructor.
        // No explicit waitpid() or release() occurs here.
    }

    check(
        ::close(cleanup_pipe[1]) == 0,
        "Cleanup test pipe descriptor closed"
    );

    errno = 0;

    const pid_t cleanup_wait =
        ::waitpid(cleanup_child, nullptr, WNOHANG);

    const int cleanup_wait_error = errno;

    check(
        cleanup_wait == -1 && cleanup_wait_error == ECHILD,
        "ChildProcessGuard destructor reaped child"
    );

    std::cout << "\nRESULT: "
              << passed << " passed, "
              << failed << " failed\n";

    return failed == 0 && passed == 15 ? 0 : 1;
}
