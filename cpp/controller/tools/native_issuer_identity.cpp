#include <aegis/control/native_client_pin.hpp>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <array>
#include <algorithm>
#include <cerrno>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <span>
#include <stdexcept>
#include <vector>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {
using namespace aegis;
void require(bool ok, const char* why) { if (!ok) throw std::runtime_error(why); }
struct File {
    int fd;
    ~File() { if (fd >= 0) ::close(fd); }
};
void write_all(int fd, std::span<const std::uint8_t> bytes) {
    while (!bytes.empty()) {
        const auto n = ::write(fd, bytes.data(), bytes.size());
        if (n < 0 && errno == EINTR) continue;
        require(n > 0, "issuer file write failed"); bytes = bytes.subspan(static_cast<std::size_t>(n));
    }
}
void save(int dir, const char* name, std::span<const std::uint8_t> first,
        std::span<const std::uint8_t> second = {}) {
    File f{::openat(dir, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600)};
    require(f.fd >= 0, "issuer output exists or cannot be created");
    write_all(f.fd, first); write_all(f.fd, second);
    require(::fsync(f.fd) == 0, "issuer file fsync failed");
}
void load(int dir, const char* name, std::span<std::uint8_t> first,
        std::span<std::uint8_t> second = {}) {
    File f{::openat(dir, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)};
    struct stat s{};
    require(f.fd >= 0 && ::fstat(f.fd, &s) == 0 && S_ISREG(s.st_mode) &&
        s.st_uid == 10001 && s.st_gid == 10001 && s.st_nlink == 1 &&
        (s.st_mode & 07777) == 0600 && s.st_size == static_cast<off_t>(first.size()+second.size()),
        "unsafe issuer file or unexpected size");
    for (auto bytes : {first,second}) {
        while (!bytes.empty()) {
            const auto n = ::read(f.fd, bytes.data(), bytes.size());
            if (n < 0 && errno == EINTR) continue;
            require(n > 0, "issuer file read failed");bytes=bytes.subspan(static_cast<std::size_t>(n));
        }
    }
    std::uint8_t extra{}; ssize_t n;
    do { n=::read(f.fd,&extra,1); } while (n < 0 && errno == EINTR);
    require(n == 0, "issuer file changed during read");
}
std::string fingerprint(const crypto::HybridPublicKeys& keys) {
    std::vector<std::uint8_t> public_bytes(keys.ed25519.begin(),keys.ed25519.end());
    public_bytes.insert(public_bytes.end(),keys.ml_dsa_65.begin(),keys.ml_dsa_65.end());
    std::array<unsigned char,EVP_MAX_MD_SIZE> digest{};unsigned size{};
    require(EVP_Digest(public_bytes.data(),public_bytes.size(),digest.data(),&size,EVP_sha256(),nullptr)==1 && size==32,
        "public fingerprint failed");
    std::ostringstream out;
    for (unsigned i=0;i<size;++i) out<<std::hex<<std::setfill('0')<<std::setw(2)<<unsigned(digest[i]);
    return out.str();
}
}
int main(int argc,char** argv) {
    using namespace aegis;
    ::umask(0077);
    crypto::Ed25519KeyPair ed{};
    struct Clear { crypto::Ed25519KeyPair& key; ~Clear() { OPENSSL_cleanse(key.private_key.data(),key.private_key.size()); } } clear{ed};
    crypto::MlDsa65KeyPair pq{};
    try {
        require(::geteuid()==10001 && ::getegid()==10001 && (argc==4 || argc==5),
            "usage as UID/GID 10001: native-issuer-identity create|verify allocation|grant|trust-authority DIRECTORY [ROOT_PUBLIC_PIN]");
        const std::string operation=argv[1],role=argv[2];
        require((operation=="create" && argc==4) || (operation=="verify" && argc==5),"invalid operation/arguments");
        require(role=="allocation" || role=="grant" || role=="trust-authority","invalid issuer role");
        const std::filesystem::path path=argv[3];
        require(path.is_absolute() && std::filesystem::canonical(path)==path,"issuer directory must be canonical and absolute");
        File dir{::open(path.c_str(),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)};
        struct stat s{};
        require(dir.fd>=0 && ::fstat(dir.fd,&s)==0 && S_ISDIR(s.st_mode) && s.st_uid==10001 && s.st_gid==10001 &&
            (s.st_mode&07777)==0700,"issuer directory must be control-owned mode 0700");
        const std::string role_text="version=1\nrole="+role+"\n";
        if (operation=="create") {
            for (const char* name:{"issuer.private","issuer.pub","issuer.role"})
                require(::fstatat(dir.fd,name,&s,AT_SYMLINK_NOFOLLOW)<0 && errno==ENOENT,"refusing to overwrite an existing issuer identity");
            require(crypto::ed25519_generate_key_pair(ed) && crypto::ml_dsa_65_generate_key_pair(pq),"issuer generation failed");
        } else {
            load(dir.fd,"issuer.private",ed.private_key,{pq.private_key.data(),pq.private_key.size()});
            load(dir.fd,"issuer.pub",ed.public_key,pq.public_key);
            std::vector<std::uint8_t> stored_role(role_text.size());load(dir.fd,"issuer.role",stored_role);
            require(std::equal(stored_role.begin(),stored_role.end(),role_text.begin()),"issuer role mismatch");
            std::vector<std::uint8_t> pinned;
            require(control::read_native_root_file(argv[4],1984,pinned) && pinned.size()==1984,"unsafe or invalid root public pin");
            require(std::equal(ed.public_key.begin(),ed.public_key.end(),pinned.begin()) &&
                std::equal(pq.public_key.begin(),pq.public_key.end(),pinned.begin()+ed.public_key.size()),"issuer public pin mismatch");
        }
        const crypto::HybridPublicKeys keys{ed.public_key,pq.public_key};
        const std::string domain="AegisRoute/NativeIssuerProvisioning/v1/"+role;
        std::array<std::uint8_t,32> nonce{};
        require(RAND_bytes(nonce.data(),nonce.size())==1,"proof nonce generation failed");
        std::vector<std::uint8_t> message(domain.begin(),domain.end());message.push_back(0);
        message.insert(message.end(),nonce.begin(),nonce.end());
        crypto::HybridSignature proof{};
        require(crypto::hybrid_sign(ed.private_key,pq.private_key,message,proof) &&
            crypto::hybrid_verify(keys,message,proof),"issuer hybrid proof failed");
        if (operation=="create") {
            save(dir.fd,"issuer.private",ed.private_key,{pq.private_key.data(),pq.private_key.size()});
            save(dir.fd,"issuer.pub",ed.public_key,pq.public_key);
            save(dir.fd,"issuer.role",{reinterpret_cast<const std::uint8_t*>(role_text.data()),role_text.size()});
            require(::fsync(dir.fd)==0,"issuer directory fsync failed");
        }
        std::cout<<"ISSUER_IDENTITY_"<<(operation=="create"?"CREATED":"VERIFIED")
            <<"\nrole="<<role<<"\nuid="<<::geteuid()<<"\npublic_key_sha256="<<fingerprint(keys)<<'\n';
        return 0;
    } catch (const std::exception& e) { std::cerr<<"ISSUER IDENTITY FAILED: "<<e.what()<<'\n';return 1; }
}
