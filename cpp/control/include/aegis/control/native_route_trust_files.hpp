#pragma once
#include <aegis/control/native_client_pin.hpp>
#include <aegis/control/native_trust_wire.hpp>
#include <functional>

namespace aegis::control {
struct NativeRouteTrustFiles {
    std::vector<NativeRelayTrustContext> relays;
    NativeTerminalTrustContext terminal;
    crypto::HybridPublicKeys boundary_keys;
    std::uint64_t expires_at{std::numeric_limits<std::uint64_t>::max()};
    std::vector<std::vector<std::uint8_t>> wires;
};
[[nodiscard]] inline bool read_native_public_snapshot(const std::filesystem::path& path,
        std::vector<std::uint8_t>& bytes) {
    struct Fd { int value; ~Fd() { if (value>=0) ::close(value); } } f{
        ::open(path.c_str(),O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC)};
    struct stat s{};
    if (!path.is_absolute() || std::filesystem::canonical(path)!=path || f.value<0 ||
        ::fstat(f.value,&s)!=0 || !S_ISREG(s.st_mode) || s.st_uid!=10001 || s.st_nlink!=1 ||
        (s.st_mode&0022)!=0 || s.st_size<=0 || s.st_size>1024*1024) return false;
    bytes.resize(static_cast<std::size_t>(s.st_size));
    std::size_t offset{};
    while(offset<bytes.size()) {
        const auto n=::read(f.value,bytes.data()+offset,bytes.size()-offset);
        if(n<0 && errno==EINTR)continue;
        if(n<=0)return false;
        offset+=static_cast<std::size_t>(n);
    }
    std::uint8_t extra{};ssize_t n;
    do { n=::read(f.value,&extra,1); }while(n<0 && errno==EINTR);
    return n==0;
}
[[nodiscard]] inline bool read_native_authority_pin(const std::filesystem::path& path,
        crypto::HybridPublicKeys& keys) {
    std::vector<std::uint8_t> bytes;
    if(!read_native_root_file(path,1984,bytes) || bytes.size()!=1984)return false;
    std::copy_n(bytes.begin(),keys.ed25519.size(),keys.ed25519.begin());
    std::copy(bytes.begin()+keys.ed25519.size(),bytes.end(),keys.ml_dsa_65.begin());return true;
}
using NativeTrustObserve = std::function<bool(const SignedNativeTrustSnapshot&,const std::vector<std::uint8_t>&)>;
[[nodiscard]] inline std::optional<NativeRouteTrustFiles> read_native_route_trust_files(
        const std::filesystem::path& directory,const crypto::HybridPublicKeys& authority,
        const std::vector<std::string>& relay_ids,std::uint64_t generation,
        std::string_view initiator,const crypto::HybridPublicKeys& initiator_keys,
        ExtensionGrantDirection direction,bool ipv6,const NativeTrustObserve& observe={}) {
    try {
        if(!valid_controller_route(relay_ids) || !directory.is_absolute() ||
            std::filesystem::canonical(directory)!=directory)return std::nullopt;
        struct stat d{};
        if(::lstat(directory.c_str(),&d)!=0 || !S_ISDIR(d.st_mode) || d.st_uid!=10001 || (d.st_mode&0022)!=0)
            return std::nullopt;
        const auto now=native_credential_time();
        NativeRouteTrustFiles result;
        for(std::size_t i=0;i<relay_ids.size();++i) {
            std::vector<std::uint8_t> wire;SignedNativeTrustSnapshot snapshot;
            if(!read_native_public_snapshot(directory/(relay_ids[i]+".trust"),wire) ||
                !decode_native_trust_wire(wire,snapshot) ||
                !verify_native_trust_snapshot(snapshot,authority,relay_ids[i],snapshot.trust.relay_instance_id,generation,now))
                return std::nullopt;
            NativeTrustResolver resolver(authority);
            if(!install_signed_native_trust(resolver,snapshot,authority,relay_ids[i],snapshot.trust.relay_instance_id,generation,now))
                return std::nullopt;
            // A valid signed revocation advances replay state before authorization fails.
            if(observe && !observe(snapshot,wire))return std::nullopt;
            // The private destination may initiate only a return circuit.
            if (initiator == "aegisroute-destination" &&
                direction != ExtensionGrantDirection::return_path) {
                return std::nullopt;
            }
            const auto owner=resolver.resolve(initiator,now);
            if(!owner || !same_native_credential_keys(owner->initiator_keys,initiator_keys))return std::nullopt;
            result.relays.push_back(owner->relay_trust);
            result.expires_at=std::min(result.expires_at,snapshot.expires_at);
            const auto credential=snapshot.credentials.find(initiator);
            if(credential==snapshot.credentials.end())return std::nullopt;
            result.expires_at=std::min(result.expires_at,credential->second.expires_at);
            if(i+1==relay_ids.size()) {
                const auto boundary=resolver.resolve_authenticated_boundary(direction,now,
                    ipv6?NativeBoundaryAddressFamily::ipv6:NativeBoundaryAddressFamily::ipv4);
                if(!boundary)return std::nullopt;
                result.terminal=boundary->terminal_trust;
                result.boundary_keys=boundary->identity_keys;
                result.expires_at=std::min(result.expires_at,boundary->expires_at);
            }
            result.wires.push_back(std::move(wire));
        }
        return result;
    }catch(...){return std::nullopt;}
}
} // namespace aegis::control
