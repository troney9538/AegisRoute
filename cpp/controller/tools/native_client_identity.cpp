#include <aegis/crypto/hybrid_signature.hpp>
#include <aegis/crypto/ed25519.hpp>
#include <aegis/crypto/ml_dsa_65.hpp>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <array>
#include <algorithm>
#include <cerrno>
#include <filesystem>
#include <iostream>
#include <iomanip>
#include <span>
#include <stdexcept>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {
void require(bool ok, const char* label) {
    if (!ok) throw std::runtime_error(label);
}
struct File {
    int fd;
    explicit File(int value) : fd(value) {}
    ~File() { if (fd >= 0) ::close(fd); }
    File(const File&) = delete;
};
void write_part(int fd, std::span<const std::uint8_t> bytes) {
    while (!bytes.empty()) {
        const auto n = ::write(fd, bytes.data(), bytes.size());
        if (n < 0 && errno == EINTR) continue;
        require(n > 0, "identity file write failed");
        bytes = bytes.subspan(static_cast<std::size_t>(n));
    }
}
void save(int directory, const char* name,
          std::span<const std::uint8_t> first,
          std::span<const std::uint8_t> second) {
    File file(::openat(directory, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
    require(file.fd >= 0, "identity output already exists or cannot be created");
    write_part(file.fd, first); write_part(file.fd, second);
    require(::fsync(file.fd) == 0, "identity file fsync failed");
}
}

int main(int argc, char** argv) {
    namespace fs = std::filesystem;
    using namespace aegis::crypto;
    ::umask(0077);
    try {
        require(argc == 2 && ::geteuid() != 0, "run as the client service user with one identity-directory argument");
        const fs::path path = argv[1];
        require(path.is_absolute() && fs::canonical(path) == path, "identity directory must be canonical and absolute");
        File directory(::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
        struct stat info{};
        require(directory.fd >= 0 && ::fstat(directory.fd, &info) == 0 &&
                S_ISDIR(info.st_mode) && info.st_uid == ::geteuid() &&
                (info.st_mode & 07777) == 0700, "identity directory must be client-owned mode 0700");
        for (const char* name : {"identity.private", "identity.pub"}) {
            require(::fstatat(directory.fd, name, &info, AT_SYMLINK_NOFOLLOW) < 0 && errno == ENOENT,
                    "refusing to replace an existing identity");
        }
        Ed25519KeyPair ed{};
        struct ClearEd {
            Ed25519KeyPair& key;
            ~ClearEd() { OPENSSL_cleanse(key.private_key.data(), key.private_key.size()); }
        } clear_ed{ed};
        MlDsa65KeyPair pq{};
        require(ed25519_generate_key_pair(ed) && ml_dsa_65_generate_key_pair(pq), "client key generation failed");
        std::array<std::uint8_t, 32> challenge{};
        HybridSignature proof{};
        const HybridPublicKeys keys{ed.public_key, pq.public_key};
        require(RAND_bytes(challenge.data(), challenge.size()) == 1 &&
                hybrid_sign(ed.private_key, pq.private_key, challenge, proof) &&
                hybrid_verify(keys, challenge, proof), "generated client identity proof failed");
        save(directory.fd, "identity.private", ed.private_key,
             std::span<const std::uint8_t>{pq.private_key.data(), pq.private_key.size()});
        save(directory.fd, "identity.pub", ed.public_key, pq.public_key);
        require(::fsync(directory.fd) == 0, "identity directory fsync failed");
        std::array<std::uint8_t, ed25519_public_key_size + ml_dsa_65_public_key_size> public_bytes{};
        std::copy(ed.public_key.begin(), ed.public_key.end(), public_bytes.begin());
        std::copy(pq.public_key.begin(), pq.public_key.end(), public_bytes.begin() + ed.public_key.size());
        std::array<unsigned char, EVP_MAX_MD_SIZE> digest{}; unsigned length{};
        require(EVP_Digest(public_bytes.data(), public_bytes.size(), digest.data(), &length,
                           EVP_sha256(), nullptr) == 1 && length == 32, "public fingerprint failed");
        std::cout << "CLIENT IDENTITY GENERATED AND HYBRID PROOF VERIFIED\n"
                  << "uid=" << ::geteuid() << "\npublic_key_sha256=";
        for (unsigned i = 0; i < length; ++i)
            std::cout << std::hex << std::setfill('0') << std::setw(2) << static_cast<unsigned>(digest[i]);
        std::cout << '\n';
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "CLIENT IDENTITY PROVISIONING FAILED: " << e.what() << '\n';
        return 1;
    }
}
