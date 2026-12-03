#pragma once

// Test-only process plumbing. No production startup bypass is added.
#include <aegis/control/native_credential_wire.hpp>
#include <aegis/control/native_trust_publisher.hpp>
#include <aegis/persistence/allocation_replay_schema.hpp>
#include <sqlite3.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <poll.h>
#include <fcntl.h>
#include <unistd.h>
#include <signal.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <chrono>
#include <cstring>
#include <memory>
#include <algorithm>
#include <vector>
#include <cstdint>
#include <cstdlib>
#include <iterator>

namespace native_process_fixture {
namespace fs = std::filesystem;
using namespace aegis;
using namespace aegis::control;
using Bytes = std::vector<std::uint8_t>;

inline void require(bool ok, const std::string& label) {
    if (!ok) throw std::runtime_error(label);
}
inline void pass(const std::string& label) {
    std::cout << "PASS: " << label << std::endl;
}
inline Bytes read_bytes(const fs::path& p) {
    std::ifstream f(p, std::ios::binary);
    require(bool(f), "read " + p.string());
    return Bytes(std::istreambuf_iterator<char>(f), {});
}
inline void write_bytes(const fs::path& p, const Bytes& bytes) {
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    require(bool(f), "write " + p.string());
    f.write(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    f.close();
    require(bool(f) && ::chmod(p.c_str(), 0600) == 0, "protect fixture file");
}
template<class T> inline void append(Bytes& b, const T& a) {
    b.insert(b.end(), a.data(), a.data() + a.size());
}
struct Identity {
    crypto::Ed25519KeyPair ed{};
    crypto::MlDsa65KeyPair pq{};
    Identity() {
        require(crypto::ed25519_generate_key_pair(ed) &&
                crypto::ml_dsa_65_generate_key_pair(pq), "fixture identity generation");
    }
    crypto::HybridPublicKeys public_keys() const { return {ed.public_key, pq.public_key}; }
    void save(const fs::path& dir, const std::string& name) const {
        Bytes b; append(b, ed.private_key); append(b, pq.private_key);
        write_bytes(dir / (name + ".private"), b);
        OPENSSL_cleanse(b.data(), b.size());
        b.clear(); append(b, ed.public_key); append(b, pq.public_key);
        write_bytes(dir / (name + ".pub"), b);
    }
};
inline crypto::HybridPublicKeys load_public(const fs::path& p) {
    const auto b = read_bytes(p);
    crypto::HybridPublicKeys k{};
    require(b.size() == k.ed25519.size() + k.ml_dsa_65.size(), "public fixture size");
    std::copy_n(b.begin(), k.ed25519.size(), k.ed25519.begin());
    std::copy(b.begin() + k.ed25519.size(), b.end(), k.ml_dsa_65.begin());
    return k;
}
inline NativeCredentialSet load_credentials(const fs::path& dir) {
    NativeCredentialSet c{};
    require(decode_native_credential_wire(read_bytes(dir / "credentials.bin"), c),
            "decode public route credentials");
    return c;
}
inline NativeRelayTrustContext relay_trust(const NativeCredentialSet& c,
        const crypto::HybridPublicKeys& issuer, const std::string& id) {
    NativeRelayTrustContext t{};
    t.issuer_key_id = c.terminal.binding.issuer_key_id;
    t.relay_id = id; t.relay_instance_id = id + "-instance";
    t.inventory_generation = c.inventory_generation;
    t.allocation_issuer_keys = issuer; t.grant_issuer_keys = issuer;
    return t;
}
inline NativeTerminalTrustContext terminal_trust(const NativeCredentialSet& c,
        const crypto::HybridPublicKeys& issuer) {
    const auto& b = c.terminal.binding;
    NativeTerminalTrustContext t{};
    t.relay = relay_trust(c, issuer, b.relay_id);
    t.boundary = b.boundary; t.boundary_id = b.boundary_id;
    t.boundary_instance_id = b.boundary_instance_id;
    t.boundary_address = b.boundary_address; t.boundary_port = b.boundary_port;
    return t;
}
inline void sql(sqlite3* db, const std::string& text) {
    require(sqlite3_exec(db, text.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK,
            "fixture SQL: " + std::string(sqlite3_errmsg(db)));
}
inline void database(const fs::path& p, bool allocation, const std::string& id) {
    sqlite3* db{};
    require(sqlite3_open(p.c_str(), &db) == SQLITE_OK, "fixture database open");
    try {
        if (allocation) {
            sql(db, persistence::allocation_replay_schema);
            sql(db, "PRAGMA user_version=" + std::to_string(persistence::allocation_schema_version));
            sql(db, "PRAGMA application_id=" + std::to_string(persistence::allocation_application_id));
        } else {
            sql(db, "CREATE TABLE native_trust_sequence(id INTEGER PRIMARY KEY CHECK(id=1),"
                    "sequence BLOB NOT NULL CHECK(typeof(sequence)='blob' AND length(sequence)=8));"
                    "CREATE TABLE native_trust_identity(id INTEGER PRIMARY KEY CHECK(id=1),"
                    "relay_id TEXT NOT NULL,instance_id TEXT NOT NULL);");
            sql(db, "INSERT INTO native_trust_identity VALUES(1,'" + id + "','" + id + "-instance')");
        }
    } catch (...) { sqlite3_close(db); throw; }
    require(sqlite3_close(db) == SQLITE_OK && ::chmod(p.c_str(), 0600) == 0,
            "fixture database close/protect");
}
struct Event {
    std::uint64_t circuit{};
    std::uint64_t state_size{};
    std::uint32_t kind{}; // 0 ready, 1 dispatch, 2 boundary record, 3 boundary closed
    std::uint32_t type{};
    std::uint32_t ok{};
    std::uint32_t pid{};
};
inline void emit(int fd, Event e) {
    e.pid = static_cast<std::uint32_t>(::getpid());
    ssize_t n;
    do { n = ::write(fd, &e, sizeof(e)); } while (n < 0 && errno == EINTR);
    require(n == sizeof(e), "worker event pipe write");
}
struct Listener {
    int fd{-1}; std::uint16_t port{}; int family{};
    explicit Listener(int af) : family(af) {
        fd = ::socket(af, SOCK_STREAM | SOCK_CLOEXEC, 0);
        require(fd >= 0, "loopback listener socket");
        sockaddr_storage storage{}; socklen_t len{};
        if (af == AF_INET) {
            auto* a = reinterpret_cast<sockaddr_in*>(&storage);
            a->sin_family = AF_INET; a->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            len = sizeof(*a);
        } else {
            auto* a = reinterpret_cast<sockaddr_in6*>(&storage);
            a->sin6_family = AF_INET6; a->sin6_addr = in6addr_loopback;
            int one = 1;
            require(::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one)) == 0,
                    "IPv6-only fixture listener");
            len = sizeof(*a);
        }
        require(::bind(fd, reinterpret_cast<sockaddr*>(&storage), len) == 0 &&
                ::listen(fd, 16) == 0 &&
                ::getsockname(fd, reinterpret_cast<sockaddr*>(&storage), &len) == 0,
                "bind loopback ephemeral port");
        port = af == AF_INET ? ntohs(reinterpret_cast<sockaddr_in*>(&storage)->sin_port)
                            : ntohs(reinterpret_cast<sockaddr_in6*>(&storage)->sin6_port);
    }
    Listener(const Listener&) = delete;
    ~Listener() { if (fd >= 0) ::close(fd); }
};
struct Child {
    pid_t pid{-1}; int events{-1};
    Child() = default; Child(const Child&) = delete;
    ~Child() {
        if (pid > 0) { ::kill(pid, SIGKILL); int s; while (::waitpid(pid, &s, 0) < 0 && errno == EINTR) {} }
        if (events >= 0) ::close(events);
    }
    Event next() {
        pollfd p{events, POLLIN, 0};
        int rc; do { rc = ::poll(&p, 1, 15000); } while (rc < 0 && errno == EINTR);
        require(rc > 0 && (p.revents & POLLIN), "worker event deadline pid=" + std::to_string(pid));
        Event e{}; ssize_t n;
        do { n = ::read(events, &e, sizeof(e)); } while (n < 0 && errno == EINTR);
        require(n == sizeof(e) && e.pid == static_cast<std::uint32_t>(pid), "worker event identity");
        return e;
    }
    Event dispatch(std::uint32_t type, bool ok, std::uint64_t states) {
        for (unsigned i = 0; i < 32; ++i) {
            auto e = next();
            if (e.kind == 1 && e.type == type) {
                require(bool(e.ok) == ok && e.state_size == states,
                        "dispatch result/state pid=" + std::to_string(pid) +
                        " type=" + std::to_string(type) + " ok=" + std::to_string(e.ok) +
                        " states=" + std::to_string(e.state_size));
                return e;
            }
        }
        throw std::runtime_error("expected dispatch event missing");
    }
    void wait_success() {
        int s{}; pid_t got;
        do { got = ::waitpid(pid, &s, 0); } while (got < 0 && errno == EINTR);
        require(got == pid, "wait worker"); pid = -1;
        require(WIFEXITED(s) && WEXITSTATUS(s) == 0, "worker exited successfully");
    }
};
inline std::unique_ptr<Child> spawn(const fs::path& exe, const std::string& role,
        const fs::path& dir, const std::string& id, Listener& listener,
        const std::string& policy) {
    int pipefd[2]{}; require(::pipe2(pipefd, O_CLOEXEC) == 0, "event pipe");
    auto c = std::make_unique<Child>();
    const auto l = std::to_string(listener.fd), e = std::to_string(pipefd[1]);
    const int log = ::open((dir / (id + ".log")).c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    require(log >= 0, "worker log");
    std::cout.flush(); std::cerr.flush();
    c->pid = ::fork();
    if (c->pid == 0) {
        ::dup2(log, STDOUT_FILENO); ::dup2(log, STDERR_FILENO);
        if (::fcntl(listener.fd, F_SETFD, 0) < 0 || ::fcntl(pipefd[1], F_SETFD, 0) < 0)
            std::_Exit(120);
        // All other harness descriptors are CLOEXEC. Exec discards parent memory.
        ::execl(exe.c_str(), exe.c_str(), role.c_str(), dir.c_str(), id.c_str(),
                l.c_str(), e.c_str(), policy.c_str(), static_cast<char*>(nullptr));
        std::_Exit(121);
    }
    ::close(log); ::close(pipefd[1]);
    require(c->pid > 0, "fork worker"); c->events = pipefd[0];
    require(c->next().kind == 0, "worker ready after exec");
    return c;
}
} // namespace native_process_fixture
