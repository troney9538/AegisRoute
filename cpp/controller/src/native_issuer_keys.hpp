#pragma once
#include <aegis/control/native_route_trust_files.hpp>
#include <openssl/crypto.h>
#include <openssl/rand.h>

namespace aegis::controller {
class NativeIssuerKeys final {
public:
    ~NativeIssuerKeys() {
        OPENSSL_cleanse(allocation_ed.data(),allocation_ed.size());
        OPENSSL_cleanse(grant_ed.data(),grant_ed.size());
    }
    [[nodiscard]] bool initialize(const std::filesystem::path& configuration) {
        try {
            if(::geteuid()!=10001 || !control::read_native_root_file(configuration,4096,configuration_bytes_))return false;
            path_=configuration;
            const std::string text(configuration_bytes_.begin(),configuration_bytes_.end());
            if(text.find('\0')!=std::string::npos)return false;
            std::size_t offset{};
            while(offset<text.size()) {
                auto end=text.find('\n',offset);if(end==std::string::npos)end=text.size();
                const auto line=text.substr(offset,end-offset);const auto equal=line.find('=');
                if(equal==std::string::npos || equal==0 || equal+1==line.size() ||
                    !fields_.emplace(line.substr(0,equal),line.substr(equal+1)).second)return false;
                offset=end+1;
            }
            if(fields_.size()!=6 || fields_["version"]!="1" || !control::native_credential_identifier(fields_["issuer_key_id"]))return false;
            issuer_id=fields_.at("issuer_key_id");
            if(!load("allocation",allocation_ed,allocation_pq,allocation_public) ||
                !load("grant",grant_ed,grant_pq,grant_public) ||
                allocation_public.ed25519==grant_public.ed25519 || allocation_public.ml_dsa_65==grant_public.ml_dsa_65)return false;
            return current();
        }catch(...){return false;}
    }
    [[nodiscard]] bool current() const {
        std::vector<std::uint8_t> bytes;crypto::HybridPublicKeys allocation{},grant{};
        return control::read_native_root_file(path_,4096,bytes) && bytes==configuration_bytes_ &&
            control::read_native_authority_pin(fields_.at("allocation_public_key"),allocation) &&
            control::read_native_authority_pin(fields_.at("grant_public_key"),grant) &&
            control::same_native_credential_keys(allocation,allocation_public) &&
            control::same_native_credential_keys(grant,grant_public);
    }
    std::string issuer_id;
    crypto::Ed25519PrivateKey allocation_ed{},grant_ed{};
    crypto::MlDsa65PrivateKey allocation_pq{},grant_pq{};
    crypto::HybridPublicKeys allocation_public{},grant_public{};
private:
    bool load(const std::string& role,crypto::Ed25519PrivateKey& ed,
            crypto::MlDsa65PrivateKey& pq,crypto::HybridPublicKeys& public_keys) {
        const std::filesystem::path path=fields_.at(role+"_private_key");
        struct stat parent{};
        if(!path.is_absolute() || std::filesystem::canonical(path)!=path ||
            ::lstat(path.parent_path().c_str(),&parent)!=0 || !S_ISDIR(parent.st_mode) ||
            parent.st_uid!=10001 || (parent.st_mode&07777)!=0700 ||
            !control::read_native_authority_pin(fields_.at(role+"_public_key"),public_keys))return false;
        struct Fd { int value;~Fd(){if(value>=0)::close(value);} } f{
            ::open(path.c_str(),O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC)};
        struct stat file{};
        if(f.value<0 || ::fstat(f.value,&file)!=0 || !S_ISREG(file.st_mode) || file.st_uid!=10001 ||
            file.st_nlink!=1 || (file.st_mode&07777)!=0600 || file.st_size!=static_cast<off_t>(ed.size()+pq.size()))return false;
        for(auto span:{std::span<std::uint8_t>{ed},std::span<std::uint8_t>{pq.data(),pq.size()}}) {
            while(!span.empty()) {
                const auto n=::read(f.value,span.data(),span.size());
                if(n<0 && errno==EINTR)continue;
                if(n<=0)return false;
                span=span.subspan(static_cast<std::size_t>(n));
            }
        }
        const std::string domain="AegisRoute/NativeIssuerProvisioning/v1/"+role;
        std::vector<std::uint8_t> message(domain.begin(),domain.end());message.push_back(0);
        std::array<std::uint8_t,32> nonce{};crypto::HybridSignature proof{};
        if(RAND_bytes(nonce.data(),nonce.size())!=1)return false;
        message.insert(message.end(),nonce.begin(),nonce.end());
        return crypto::hybrid_sign(ed,pq,message,proof) && crypto::hybrid_verify(public_keys,message,proof);
    }
    std::filesystem::path path_;
    std::map<std::string,std::string> fields_;
    std::vector<std::uint8_t> configuration_bytes_;
};
} // namespace aegis::controller
