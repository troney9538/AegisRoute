#include <aegis/control/native_session_enrollment.hpp>
#include <filesystem>
#include <iostream>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <cstring>
#include <stdexcept>

namespace {
struct Fd { int fd{-1}; ~Fd() { if (fd >= 0) ::close(fd); } };
bool load_key(const std::filesystem::path& directory,
        aegis::crypto::Ed25519PrivateKey& ed, aegis::crypto::MlDsa65PrivateKey& pq) {
    if (!directory.is_absolute() || std::filesystem::canonical(directory) != directory) return false;
    struct stat st{};
    if (::lstat(directory.c_str(), &st) != 0 || !S_ISDIR(st.st_mode) ||
        st.st_uid != ::geteuid() || (st.st_mode & 07777) != 0700) return false;
    Fd file{::open((directory / "identity.private").c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)};
    if (file.fd < 0 || ::fstat(file.fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_uid != ::geteuid() || st.st_nlink != 1 || (st.st_mode & 07777) != 0600 ||
        st.st_size != static_cast<off_t>(ed.size() + pq.size())) return false;
    for (auto bytes : {std::span<std::uint8_t>{ed}, std::span<std::uint8_t>{pq.data(), pq.size()}}) {
        while (!bytes.empty()) {
            const auto n = ::read(file.fd, bytes.data(), bytes.size());
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) return false;
            bytes = bytes.subspan(static_cast<std::size_t>(n));
        }
    }
    char extra{}; ssize_t n;
    do { n = ::read(file.fd, &extra, 1); } while (n < 0 && errno == EINTR);
    return n == 0;
}
}
int main(int argc, char** argv) {
    using namespace aegis::control;
    aegis::crypto::Ed25519PrivateKey ed{};
    struct ClearEd { aegis::crypto::Ed25519PrivateKey& key;
        ~ClearEd() { OPENSSL_cleanse(key.data(), key.size()); } } cleanup{ed};
    aegis::crypto::MlDsa65PrivateKey pq{};
    try {
        if (argc != 6 || ::geteuid() == 0) throw std::runtime_error(
            "usage: native-client-enroll SOCKET IDENTITY_DIRECTORY INITIATOR outbound|return 3|4 (run as client)");
        const std::string mode = argv[4], hops = argv[5];
        if ((mode != "outbound" && mode != "return") || (hops != "3" && hops != "4"))
            throw std::runtime_error("invalid direction/hop count");
        if (!load_key(argv[2], ed, pq)) throw std::runtime_error("client private identity is unavailable or unsafe");
        const std::filesystem::path path = argv[1];
        const auto text = path.string();
        sockaddr_un address{}; address.sun_family = AF_UNIX;
        if (!path.is_absolute() || text.size() >= sizeof(address.sun_path)) throw std::runtime_error("invalid enrollment socket path");
        std::memcpy(address.sun_path, text.c_str(), text.size() + 1);
        Fd connection{::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0)};
        if (connection.fd < 0 || ::connect(connection.fd,
                reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0)
            throw std::runtime_error("enrollment socket connection failed");
        NativePendingSessionReceipt receipt;
        const auto direction = mode == "outbound" ? ExtensionGrantDirection::outbound
                                                  : ExtensionGrantDirection::return_path;
        if (!request_native_session_enrollment(connection.fd, 10001, argv[3], direction,
                static_cast<std::uint8_t>(hops[0] - '0'), ed, pq, receipt))
            throw std::runtime_error("session enrollment rejected");
        std::cout << "SESSION_ID=" << receipt.session_id << '\n'
                  << "SESSION_EXPIRES_AT=" << receipt.expires_at << '\n'
                  << "SESSION_STATUS=" << (receipt.route_allocated ? "ROUTE_ALLOCATED" : "PENDING_ROUTE")
                  << "\nCREDENTIALS_ISSUED=0\n";
        if (receipt.route_allocated) {
            std::cout << "INVENTORY_GENERATION=" << receipt.inventory_generation << "\nHOP_CIRCUIT_IDS=";
            for (std::size_t i = 0; i < receipt.hop_circuit_ids.size(); ++i)
                std::cout << (i ? "," : "") << receipt.hop_circuit_ids[i];
            std::cout << '\n';
            std::cout << "RELAY_IDS=";
            for(std::size_t i=0;i<receipt.relay_ids.size();++i)std::cout<<(i?",":"")<<receipt.relay_ids[i];
            std::cout<<'\n';
        }
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "CLIENT ENROLLMENT FAILED: " << e.what() << '\n'; return 1;
    }
}
