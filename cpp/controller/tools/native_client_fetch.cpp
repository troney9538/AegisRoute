#include <aegis/control/native_session_enrollment.hpp>
#include <aegis/control/native_route_trust_files.hpp>
#include <aegis/control/native_selected_credentials.hpp>
#include <aegis/control/native_credential_wire.hpp>
#include <iomanip>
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
int main(int argc,char** argv) {
    using namespace aegis::control;
    aegis::crypto::Ed25519PrivateKey ed{};
    struct Clear { aegis::crypto::Ed25519PrivateKey& key;~Clear(){OPENSSL_cleanse(key.data(),key.size());} } clear{ed};
    aegis::crypto::MlDsa65PrivateKey pq{};
    try {
        if((argc!=9 && argc!=10) || ::geteuid()==0)throw std::runtime_error("usage: native-client-fetch ENROLL_SOCKET CREDENTIAL_SOCKET IDENTITY_DIR INITIATOR outbound|return 3|4 AUTHORITY_PIN TRUST_DIR [NEW_PUBLIC_CREDENTIAL_FILE]");
        const std::string mode=argv[5],hops=argv[6];
        if((mode!="outbound" && mode!="return") || (hops!="3" && hops!="4"))throw std::runtime_error("invalid direction/hop count");
        if(!load_key(argv[3],ed,pq))throw std::runtime_error("unsafe/unavailable client identity");
        aegis::crypto::HybridPublicKeys public_keys{};
        const auto pubpath=std::filesystem::path(argv[3])/"identity.pub";
        Fd pub{::open(pubpath.c_str(),O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC)};
        struct stat info{};
        if(pub.fd<0 || ::fstat(pub.fd,&info)!=0 || !S_ISREG(info.st_mode) || info.st_uid!=::geteuid() ||
            info.st_nlink!=1 || (info.st_mode&07777)!=0600 || info.st_size!=1984)throw std::runtime_error("unsafe client public identity");
        for(auto bytes:{std::span<std::uint8_t>{public_keys.ed25519},std::span<std::uint8_t>{public_keys.ml_dsa_65}}) {
            while(!bytes.empty()) {
                const auto n=::read(pub.fd,bytes.data(),bytes.size());
                if(n<0 && errno==EINTR)continue;
                if(n<=0)throw std::runtime_error("public identity read failed");
                bytes=bytes.subspan(static_cast<std::size_t>(n));
            }
        }
        const auto connect_to=[](const char* value) {
            const std::filesystem::path path=value;const auto text=path.string();
            sockaddr_un address{};address.sun_family=AF_UNIX;
            if(!path.is_absolute() || text.size()>=sizeof(address.sun_path))throw std::runtime_error("invalid socket path");
            std::memcpy(address.sun_path,text.c_str(),text.size()+1);
            const int fd=::socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0);
            if(fd<0)throw std::runtime_error("socket failed");
            if(::connect(fd,reinterpret_cast<sockaddr*>(&address),sizeof(address))!=0) {
                ::close(fd);throw std::runtime_error("socket connection failed");
            }
            return fd;
        };
        const auto direction=mode=="outbound"?ExtensionGrantDirection::outbound:ExtensionGrantDirection::return_path;
        NativePendingSessionReceipt receipt;
        {
            Fd connection{connect_to(argv[1])};
            if(!request_native_session_enrollment(connection.fd,10001,argv[4],direction,
                    static_cast<std::uint8_t>(hops[0]-'0'),ed,pq,receipt) || !receipt.route_allocated)
                throw std::runtime_error("session has no currently authorized allocation");
        }
        aegis::crypto::HybridPublicKeys authority{};
        if(!read_native_authority_pin(argv[7],authority))throw std::runtime_error("unsafe Trust authority pin");
        const auto trusted=read_native_route_trust_files(argv[8],authority,receipt.relay_ids,
            receipt.inventory_generation,argv[4],public_keys,direction,false);
        if(!trusted)throw std::runtime_error("current signed route Trust unavailable");
        NativeCredentialIpcSession session{::geteuid(),receipt.session_id,argv[4],public_keys,direction};
        NativeCredentialSet credentials;
        Fd connection{connect_to(argv[2])};
        if(!request_selected_native_credentials(connection.fd,10001,session,trusted->relays,trusted->terminal,ed,pq,credentials))
            throw std::runtime_error("credential transaction rejected");
        const auto after=read_native_route_trust_files(argv[8],authority,receipt.relay_ids,
            receipt.inventory_generation,argv[4],public_keys,direction,false);
        aegis::crypto::HybridPublicKeys current{};
        if(!after || after->wires!=trusted->wires || !read_native_authority_pin(argv[7],current) ||
            !same_native_credential_keys(current,authority) || credentials.inventory_generation!=receipt.inventory_generation ||
            credentials.expires_at>receipt.expires_at || credentials.expires_at>after->expires_at)
            throw std::runtime_error("Trust or session changed during delivery");
        for(std::size_t i=0;i<receipt.hop_circuit_ids.size();++i) {
            const auto id=i<credentials.intermediates.size()?credentials.intermediates[i].allocation.expected_binding.circuit_id:
                credentials.terminal.binding.circuit_id;
            if(id!=receipt.hop_circuit_ids[i])throw std::runtime_error("credential circuit differs from retained allocation");
        }
        if(argc==10){
            const std::filesystem::path destination=argv[9];
            if(!destination.is_absolute() || destination.lexically_normal()!=destination || destination.filename().empty() ||
                std::filesystem::canonical(destination.parent_path())!=destination.parent_path())throw std::runtime_error("invalid public credential output path");
            Fd directory{::open(destination.parent_path().c_str(),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)};
            struct stat parent{};
            if(directory.fd<0 || ::fstat(directory.fd,&parent)!=0 || parent.st_uid!=::geteuid() ||
                (parent.st_mode&07777)!=0700)throw std::runtime_error("public credential output parent must be service-owned mode 0700");
            std::vector<std::uint8_t> wire;
            if(!encode_native_credential_wire(credentials,wire))throw std::runtime_error("public credential encoding failed");
            Fd file{::openat(directory.fd,destination.filename().c_str(),O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600)};
            if(file.fd<0)throw std::runtime_error("public credential output exists or cannot be created");
            std::span<const std::uint8_t> pending{wire};
            while(!pending.empty()){
                const auto count=::write(file.fd,pending.data(),pending.size());
                if(count<0 && errno==EINTR)continue;
                if(count<=0)throw std::runtime_error("public credential output write failed");
                pending=pending.subspan(static_cast<std::size_t>(count));
            }
            if(::fchmod(file.fd,0600)!=0 || ::fsync(file.fd)!=0 || ::fsync(directory.fd)!=0)throw std::runtime_error("public credential output synchronization failed");
        }
        std::cout<<"SESSION_ID="<<receipt.session_id<<"\nDIRECTION="<<mode<<"\nCREDENTIALS_ISSUED=1\nHOPS="<<hops
            <<"\nEXPIRES_AT="<<credentials.expires_at<<"\nDELIVERY_NONCE=";
        for(auto byte:credentials.delivery_nonce)std::cout<<std::hex<<std::setfill('0')<<std::setw(2)<<unsigned(byte);
        std::cout<<"\n";
        return 0;
    }catch(const std::exception& e){std::cerr<<"CLIENT CREDENTIAL FETCH FAILED: "<<e.what()<<'\n';return 1;}
}
