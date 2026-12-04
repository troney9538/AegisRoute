#pragma once

#include "native_credential_admission.hpp"
#include <aegis/control/native_credential_ipc.hpp>
#include <aegis/control/native_controller_sessions.hpp>
#include <aegis/control/native_selected_credentials.hpp>

#include <filesystem>
#include <iostream>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <csignal>
#include <cstring>

namespace aegis::client::credential_fixture {

struct Fd final {
    int value{-1};
    explicit Fd(int fd = -1) : value(fd) {}
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    ~Fd() { if (value >= 0) ::close(value); }
};

struct Child final {
    pid_t pid{-1};
    ~Child() {
        if (pid > 0) {
            ::kill(pid, SIGKILL);
            int status{};
            while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
        }
    }
};

struct Directory final {
    std::string directory;
    std::string socket;
    ~Directory() {
        if (!socket.empty())
            ::unlink(socket.c_str());
        if (!directory.empty())
            ::rmdir(directory.c_str());
    }
};

template<typename Array>
void append_public(std::vector<std::uint8_t>& bytes, const Array& value)
{
    bytes.insert(bytes.end(), value.begin(), value.end());
}

template<typename Array>
bool take_public(
    std::span<const std::uint8_t>& bytes, Array& output)
{
    if (bytes.size() < output.size())
        return false;
    std::copy_n(bytes.begin(), output.size(), output.begin());
    bytes = bytes.subspan(output.size());
    return true;
}

// Test-only trusted bootstrap channel. It transfers public fixture Trust
// and the worker's public identity; never Controller private key material.
// The worker generates its own private identity only after exec.
template<typename Factory, typename Check>
void exercise_ipc(
    const control::NativeCredentialSet& prototype,
    std::span<const control::NativeRelayTrustContext> trust,
    const Factory& factory,
    const Check& check)
{
    using namespace control;
    using namespace control::credential_ipc_detail;

    std::vector<std::uint8_t> wire{};
    NativeCredentialSet decoded{};
    check(encode_native_credential_wire(prototype, wire) &&
          decode_native_credential_wire(wire, decoded),
          "Credential wire canonical round trip");

    auto malformed = wire;
    malformed.push_back(0);
    check(!decode_native_credential_wire(malformed, decoded),
          "Credential wire trailing bytes rejected");
    if (!wire.empty()) {
        malformed = wire;
        malformed[4] ^= 1;
        check(!decode_native_credential_wire(malformed, decoded),
              "Credential wire wrong version rejected");
    }
    for (std::size_t size : {
            std::size_t{0}, std::size_t{4}, wire.size() - 1}) {
        check(!decode_native_credential_wire(
                  std::span<const std::uint8_t>(wire).first(size), decoded),
              "Truncated credential wire rejected");
    }

    for (const std::string mode : {
            "valid", "wrong-session", "wrong-key",
            "wrong-server-uid", "wrong-client-uid", "revoked"}) {
        std::cout.flush();
        std::cerr.flush();

        char pattern[] = "/tmp/aegis-credential-ipc-XXXXXX";
        const char* directory = ::mkdtemp(pattern);
        if (!directory) {
            check(false, "IPC fixture directory");
            return;
        }
        Directory cleanup{directory, std::string(directory) + "/socket"};
        Fd listener{::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0)};
        sockaddr_un address{};
        address.sun_family = AF_UNIX;
        if (cleanup.socket.size() >= sizeof(address.sun_path)) {
            check(false, "IPC fixture path bound");
            return;
        }
        std::memcpy(address.sun_path, cleanup.socket.c_str(),
                    cleanup.socket.size() + 1);
        if (listener.value < 0 ||
            ::bind(listener.value,
                   reinterpret_cast<sockaddr*>(&address),
                   sizeof(address)) != 0 ||
            ::chmod(cleanup.socket.c_str(), 0600) != 0 ||
            ::listen(listener.value, 2) != 0) {
            check(false, "IPC fixture listener");
            return;
        }

        int bootstrap[2]{-1, -1};
        if (::socketpair(
                AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, bootstrap) != 0) {
            check(false, "IPC public bootstrap channel");
            return;
        }
        Fd parent_bootstrap{bootstrap[0]};
        Fd worker_bootstrap{bootstrap[1]};
        const auto worker =
            std::filesystem::read_symlink("/proc/self/exe").parent_path() /
            "aegis-native-credential-ipc-worker";

        Child child{};
        child.pid = ::fork();
        if (child.pid == 0) {
            if (::dup2(worker_bootstrap.value, 100) < 0 ||
                ::fcntl(100, F_SETFD, 0) < 0)
                std::_Exit(120);
            ::execl(
                worker.c_str(), worker.c_str(),
                cleanup.socket.c_str(), mode.c_str(),
                static_cast<char*>(nullptr));
            std::_Exit(121);
        }
        if (child.pid < 0) {
            check(false, "IPC worker fork");
            return;
        }

        ::close(worker_bootstrap.value);
        worker_bootstrap.value = -1;

        const auto bootstrap_deadline =
            std::chrono::steady_clock::now() + std::chrono::seconds{10};
        std::vector<std::uint8_t> public_wire{};
        crypto::HybridPublicKeys worker_keys{};
        bool bootstrap_ok = read_frame(
            parent_bootstrap.value, 4, 8192,
            bootstrap_deadline, public_wire);
        auto public_span =
            std::span<const std::uint8_t>(public_wire);
        bootstrap_ok = bootstrap_ok &&
            take_public(public_span, worker_keys.ed25519) &&
            take_public(public_span, worker_keys.ml_dsa_65) &&
            public_span.empty();

        NativeCredentialSet provisioned{};
        const std::array<std::uint8_t, 32> initial_nonce{};
        bootstrap_ok = bootstrap_ok &&
            factory(worker_keys, initial_nonce, provisioned);

        std::vector<std::uint8_t> config{}, provisioned_wire{};
        if (bootstrap_ok)
            bootstrap_ok =
                encode_native_credential_wire(provisioned, provisioned_wire);
        if (bootstrap_ok) {
            append_public(config, trust.front().allocation_issuer_keys.ed25519);
            append_public(config, trust.front().allocation_issuer_keys.ml_dsa_65);
            append_public(config, trust.front().grant_issuer_keys.ed25519);
            append_public(config, trust.front().grant_issuer_keys.ml_dsa_65);
            config.insert(config.end(),
                          provisioned_wire.begin(), provisioned_wire.end());
            bootstrap_ok = send_frame(
                parent_bootstrap.value, 5, config, bootstrap_deadline);
        }
        check(bootstrap_ok, "Exec worker public-only fixture provisioning");
        if (!bootstrap_ok)
            return;

        ::close(parent_bootstrap.value);
        parent_bootstrap.value = -1;

        pollfd pending{listener.value, POLLIN, 0};
        const bool connected = ::poll(&pending, 1, 5000) > 0 &&
            (pending.revents & POLLIN) != 0;
        check(connected, "Separate executable connected to credential socket");
        if (!connected)
            return;

        Fd accepted{::accept4(
            listener.value, nullptr, nullptr, SOCK_CLOEXEC)};
        if (accepted.value < 0) {
            check(false, "Credential socket accept");
            return;
        }

        NativeCredentialIpcSession session{};
        session.authorized_uid = mode == "wrong-client-uid"
            ? static_cast<uid_t>(::geteuid() + 1) : ::geteuid();
        session.session_id = provisioned.session_id;
        session.initiator_id = provisioned.initiator_id;
        session.initiator_keys = worker_keys;
        session.direction = provisioned.direction;

        unsigned issued{};
        NativeControllerSessions sessions;
        const bool enrolled = sessions.enroll(
            session, native_credential_time() + 30,
            [&] { return mode != "revoked"; },
            [&](const auto& nonce, NativeCredentialSet& output) {
                ++issued;
                return factory(worker_keys, nonce, output);
            });
        check(enrolled, "Controller registers independently authorized session");
        const bool delivered = enrolled && serve_selected_native_credentials(
            accepted.value, sessions);

        int status{};
        pid_t waited{};
        do {
            waited = ::waitpid(child.pid, &status, 0);
        } while (waited < 0 && errno == EINTR);
        if (waited == child.pid)
            child.pid = -1;

        const bool expected = mode == "valid";
        check(delivered == expected,
              "IPC delivery follows peer/session/proof authorization");
        check(issued == (expected ? 1U : 0U),
              "Denied IPC requests cause zero credential issuance");
        check(waited > 0 && WIFEXITED(status) &&
                  WEXITSTATUS(status) == 0,
              "Independent client verifies expected IPC outcome");
    }
}

} // namespace aegis::client::credential_fixture
