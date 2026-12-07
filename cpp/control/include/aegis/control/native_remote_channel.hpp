#pragma once
#include <aegis/crypto/hybrid_signature.hpp>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <algorithm>
#include <array>
#include <chrono>
#include <csignal>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <map>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>
#include <cerrno>
#include <fcntl.h>
#include <poll.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <aegis/crypto/x25519.hpp>
#include <aegis/crypto/ml_kem_768.hpp>
#include <aegis/crypto/hkdf_sha256.hpp>
#include <aegis/crypto/chacha20_poly1305.hpp>
#include <functional>
namespace aegis::control::remote {
using namespace aegis::crypto;
using Bytes=std::vector<std::uint8_t>;
using Nonce=std::array<std::uint8_t,32>;
using Clock=std::chrono::steady_clock;
inline constexpr std::uint16_t port=17203;
constexpr std::size_t signature_size=64+3309;
inline void require(bool yes,const char* why){if(!yes)throw std::runtime_error(why);
}
struct Fd {
    int value{-1};
    ~Fd(){if(value>=0)::close(value);
    }
    Fd()=default;
    explicit Fd(int fd):value(fd){}
    Fd(const Fd&)=delete;
    Fd& operator=(const Fd&)=delete;
};
struct Keys {
    Ed25519PrivateKey ed{};
    MlDsa65PrivateKey pq{};
    HybridPublicKeys pub{};
    ~Keys(){OPENSSL_cleanse(ed.data(),ed.size());
    }
};
struct Config { std::string role,peer,account,source,server;
std::uint8_t tag;
};
inline Config configuration(const std::string& role){
    if(role=="client")return {role,"aegisroute-client","aegis-client","10.51.0.10","10.51.0.1",1};
    if(role=="destination")return {role,"aegisroute-destination","aegis-destination","10.52.0.10","10.52.0.1",2};
    throw std::runtime_error("invalid bootstrap role");
}
inline Bytes root_file(const std::filesystem::path& path,std::size_t maximum){
    require(path.is_absolute() && path.lexically_normal()==path,"invalid public pin path");
    Fd directory{::open("/",O_RDONLY|O_DIRECTORY|O_CLOEXEC)};
    struct stat info{};
    const auto protected_entry=[&]{return ::fstat(directory.value,&info)==0 && info.st_uid==0 && !(info.st_mode&0022);
    };
    require(directory.value>=0 && protected_entry(),"unsafe root path");
    for(const auto& part:path.parent_path().relative_path()){
        const int next=::openat(directory.value,part.c_str(),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        require(next>=0,"public pin parent unavailable");
        ::close(directory.value);
        directory.value=next;
        require(protected_entry() && S_ISDIR(info.st_mode),"untrusted public pin parent");
    }
    Fd file{::openat(directory.value,path.filename().c_str(),O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC)};
    require(file.value>=0 && ::fstat(file.value,&info)==0 && S_ISREG(info.st_mode) && info.st_uid==0 &&
        info.st_nlink==1 && !(info.st_mode&0022) && info.st_size>0 && static_cast<std::size_t>(info.st_size)<=maximum,"unsafe public pin file");
    Bytes result(static_cast<std::size_t>(info.st_size));
    std::size_t offset{};
    while(offset<result.size()){
        const auto n=::read(file.value,result.data()+offset,result.size()-offset);
        if(n<0 && errno==EINTR)continue;
        require(n>0,"public pin read failed");
        offset+=static_cast<std::size_t>(n);
    }
    std::uint8_t extra{};
    require(::read(file.value,&extra,1)==0,"public pin changed");
    return result;
}
inline HybridPublicKeys public_pin(const std::filesystem::path& path){
    const auto bytes=root_file(path,1984);
    require(bytes.size()==1984,"invalid public key size");
    HybridPublicKeys key{};
    std::copy_n(bytes.begin(),32,key.ed25519.begin());
    std::copy(bytes.begin()+32,bytes.end(),key.ml_dsa_65.begin());
    return key;
}
inline bool same(const HybridPublicKeys& a,const HybridPublicKeys& b){return a.ed25519==b.ed25519 && a.ml_dsa_65==b.ml_dsa_65;
}
inline Nonce nonce(){Nonce value{};
require(RAND_bytes(value.data(),value.size())==1,"nonce generation failed");
return value;
}
inline Bytes signature_bytes(const HybridSignature& signature){
    Bytes bytes(signature.ed25519.begin(),signature.ed25519.end());
    bytes.insert(bytes.end(),signature.ml_dsa_65.begin(),signature.ml_dsa_65.end());
    return bytes;
}
inline HybridSignature signature(std::span<const std::uint8_t> bytes){
    require(bytes.size()==signature_size,"invalid signature size");
    HybridSignature value{};
    std::copy_n(bytes.begin(),64,value.ed25519.begin());
    std::copy(bytes.begin()+64,bytes.end(),value.ml_dsa_65.begin());
    return value;
}
inline Nonce digest(const HybridPublicKeys& key){
    Bytes public_bytes(key.ed25519.begin(),key.ed25519.end());
    public_bytes.insert(public_bytes.end(),key.ml_dsa_65.begin(),key.ml_dsa_65.end());
    Nonce result{};
    unsigned size{};
    require(EVP_Digest(public_bytes.data(),public_bytes.size(),result.data(),&size,EVP_sha256(),nullptr)==1 && size==32,"public digest failed");
    return result;
}
inline Bytes transcript(const Config& cfg,const Nonce& client,const Nonce& server,const HybridPublicKeys& server_key,const HybridPublicKeys& peer_key){
    constexpr std::string_view domain="AegisRoute/RemoteControl/v1";
    Bytes body(domain.begin(),domain.end());
    body.push_back(0);
    body.push_back(cfg.tag);
    for(const auto& value:{std::string("ENCRYPTED_ENROLLMENT_AND_CREDENTIALS"),std::string("aegisroute-server"),cfg.peer,cfg.source,cfg.server}){
        body.push_back(static_cast<std::uint8_t>(value.size()));
        body.insert(body.end(),value.begin(),value.end());
    }
    body.push_back(static_cast<std::uint8_t>(port>>8));
    body.push_back(static_cast<std::uint8_t>(port));
    body.insert(body.end(),client.begin(),client.end());
    body.insert(body.end(),server.begin(),server.end());
    for(const auto& key:{server_key,peer_key}){const auto hash=digest(key);
    body.insert(body.end(),hash.begin(),hash.end());
    }
    return body;
}
inline Bytes proof_body(const Bytes& transcript_body,std::uint8_t phase,const Bytes& server_proof={},const Bytes& client_proof={}){
    Bytes bytes=transcript_body;
    bytes.push_back(phase);
    bytes.insert(bytes.end(),server_proof.begin(),server_proof.end());
    bytes.insert(bytes.end(),client_proof.begin(),client_proof.end());
    return bytes;
}
inline Bytes sign(const Keys& keys,const Bytes& bytes){HybridSignature out{};
require(hybrid_sign(keys.ed,keys.pq,bytes,out),"hybrid signing failed");
return signature_bytes(out);
}
inline bool verify(const HybridPublicKeys& key,const Bytes& body,const Bytes& bytes){return bytes.size()==signature_size && hybrid_verify(key,body,signature(bytes));
}
inline void load_private(Keys& keys,const std::filesystem::path& path,const std::filesystem::path& pin){
    require(path.is_absolute() && std::filesystem::canonical(path)==path,"invalid private key path");
    struct stat info{};
    require(::lstat(path.parent_path().c_str(),&info)==0 && S_ISDIR(info.st_mode) && info.st_uid==::geteuid() &&
        (info.st_mode&07777)==0700,"private key parent must be service-owned mode 0700");
    Fd file{::open(path.c_str(),O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC)};
    require(file.value>=0 && ::fstat(file.value,&info)==0 && S_ISREG(info.st_mode) && info.st_uid==::geteuid() &&
        info.st_nlink==1 && (info.st_mode&07777)==0600 && info.st_size==4064,"unsafe private key file");
    for(auto bytes:{std::span<std::uint8_t>{keys.ed},std::span<std::uint8_t>{keys.pq.data(),keys.pq.size()}}){
        while(!bytes.empty()){
            const auto n=::read(file.value,bytes.data(),bytes.size());
            if(n<0 && errno==EINTR)continue;
            require(n>0,"private key read failed");
            bytes=bytes.subspan(static_cast<std::size_t>(n));
        }
    }
    std::uint8_t extra{};
    require(::read(file.value,&extra,1)==0,"private key changed during read");
    keys.pub=public_pin(pin);
    const auto challenge=nonce();
    const Bytes body(challenge.begin(),challenge.end());
    require(verify(keys.pub,body,sign(keys,body)),"private key does not match pinned identity");
}
enum class Read { ok,closed,error };
inline Read read_exact(int fd,std::span<std::uint8_t> bytes,Clock::time_point deadline){
    const auto wanted=bytes.size();
    while(!bytes.empty()){
        if(Clock::now()>=deadline)return Read::error;
        pollfd p{fd,POLLIN,0};
        const int ready=::poll(&p,1,100);
        if(ready<0 && errno==EINTR)continue;
        if(ready<0 || (ready>0 && (p.revents&(POLLERR|POLLNVAL))))return Read::error;
        if(ready==0)continue;
        const auto n=::recv(fd,bytes.data(),bytes.size(),MSG_DONTWAIT);
        if(n<0 && (errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK))continue;
        if(n==0)return bytes.size()==wanted?Read::closed:Read::error;
        if(n<0)return Read::error;
        bytes=bytes.subspan(static_cast<std::size_t>(n));
    }
    return Read::ok;
}
inline bool send_all(int fd,std::span<const std::uint8_t> bytes,Clock::time_point deadline){
    while(!bytes.empty()){
        if(Clock::now()>=deadline)return false;
        pollfd p{fd,POLLOUT,0};
        const int ready=::poll(&p,1,100);
        if(ready<0 && errno==EINTR)continue;
        if(ready<0 || (ready>0 && (p.revents&(POLLERR|POLLHUP|POLLNVAL))))return false;
        if(ready==0)continue;
        const auto n=::send(fd,bytes.data(),bytes.size(),MSG_DONTWAIT|MSG_NOSIGNAL);
        if(n<0 && (errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK))continue;
        if(n<=0)return false;
        bytes=bytes.subspan(static_cast<std::size_t>(n));
    }
    return true;
}
inline bool send_frame(int fd,std::uint8_t type,const Bytes& body,Clock::time_point deadline){
    if(body.size()>524312)return false;
    Bytes header{'A','G','R','C',1,type};
    for(int shift=24;shift>=0;shift-=8)header.push_back(static_cast<std::uint8_t>(body.size()>>shift));
    return send_all(fd,header,deadline) && send_all(fd,body,deadline);
}
inline Read receive_frame(int fd,std::uint8_t type,Bytes& bytes,Clock::time_point deadline,std::size_t maximum=8192){
    std::array<std::uint8_t,10> header{};
    const auto result=read_exact(fd,header,deadline);
    if(result!=Read::ok)return result;
    if(!std::equal(header.begin(),header.begin()+4,std::array<std::uint8_t,4>{'A','G','R','C'}.begin()) || header[4]!=1 || header[5]!=type)return Read::error;
    std::size_t length{};
    for(unsigned i=6;i<10;++i)length=(length<<8)|header[i];
    if(length==0 || length>maximum)return Read::error;
    bytes.resize(length);
    return read_exact(fd,bytes,deadline);
}
inline bool eof(int fd,Clock::time_point deadline){std::array<std::uint8_t,1> byte{};
return read_exact(fd,byte,deadline)==Read::closed;
}
inline sockaddr_in address(const std::string& ip,std::uint16_t number){
    sockaddr_in result{};
    result.sin_family=AF_INET;
    result.sin_port=htons(number);
    require(::inet_pton(AF_INET,ip.c_str(),&result.sin_addr)==1,"invalid fixed lab address");
    return result;
}
inline Nonce hash_bytes(const Bytes& bytes){
    Nonce out{};
    unsigned size{};
    require(EVP_Digest(bytes.data(),bytes.size(),out.data(),&size,EVP_sha256(),nullptr)==1 && size==32,"transcript hash failed");
    return out;
}
inline void number(Bytes& bytes,std::uint64_t value,unsigned width=8){
    for(int shift=static_cast<int>((width-1)*8);shift>=0;shift-=8)bytes.push_back(static_cast<std::uint8_t>(value>>shift));
}
inline std::map<std::string,std::string> peer_fields(const Config& cfg){
    const auto bytes=root_file("/etc/aegisroute/remote-peers/"+cfg.peer+".conf",4096);
    const std::string text(bytes.begin(),bytes.end());
    std::map<std::string,std::string> fields;
    std::size_t offset{};
    while(offset<text.size()){
        auto end=text.find('\n',offset);
        if(end==std::string::npos)end=text.size();
        const auto line=text.substr(offset,end-offset);
        const auto equal=line.find('=');
        require(equal!=std::string::npos && fields.emplace(line.substr(0,equal),line.substr(equal+1)).second,"invalid remote peer metadata");
        offset=end+1;
    }
    require(fields.size()==8 && fields["version"]=="1" && fields["peer_id"]==cfg.peer && fields["role"]==cfg.role &&
        fields["lab_interface"]=="eth0" && fields["lab_ipv4"]==cfg.source,"remote peer role/address metadata mismatch");return fields;
}
inline HybridPublicKeys peer_pin(const Config& cfg){(void)peer_fields(cfg);
return public_pin("/etc/aegisroute/remote-peers/"+cfg.peer+".pub");
}
class Channel final {
public:
    static constexpr std::size_t maximum_plaintext=524288;
    void initialize(HkdfSha256Key&& forward,HkdfSha256Key&& reverse,const Nonce& transcript_hash,bool server){
        require(!active_,"channel already initialized");
        hash_=transcript_hash;
        if(server){send_key_=std::move(reverse);
        receive_key_=std::move(forward);
        send_direction_=2;
        receive_direction_=1;
        }
        else{send_key_=std::move(forward);
        receive_key_=std::move(reverse);
        send_direction_=1;
        receive_direction_=2;
        }
        active_=true;
    }
    bool seal(std::uint8_t kind,const Bytes& plain,Bytes& wire){
        if(!active_ || plain.empty() || plain.size()>maximum_plaintext || send_sequence_>=65536){close();
        return false;
        }
        ChaCha20Poly1305Ciphertext cipher;
        if(!chacha20_poly1305_encrypt(send_key_,iv(send_direction_,send_sequence_),plain,
            aad(send_direction_,kind,send_sequence_,plain.size()),cipher)){close();return false;}
        Bytes value;
        number(value,send_sequence_++);
        value.insert(value.end(),cipher.ciphertext.begin(),cipher.ciphertext.end());
        value.insert(value.end(),cipher.tag.begin(),cipher.tag.end());
        wire=std::move(value);
        return true;
    }
    bool open(std::uint8_t kind,const Bytes& wire,Bytes& plain){
        if(!active_ || wire.size()<25 || wire.size()>maximum_plaintext+24 || receive_sequence_>=65536){close();
        return false;
        }
        std::uint64_t sequence{};
        for(unsigned i=0;i<8;++i)sequence=(sequence<<8)|wire[i];
        if(sequence!=receive_sequence_){close();
        return false;
        }
        ChaCha20Poly1305Tag tag{};
        std::copy(wire.end()-16,wire.end(),tag.begin());
        Bytes output;
        if(!chacha20_poly1305_decrypt(receive_key_,iv(receive_direction_,sequence),
            std::span<const std::uint8_t>{wire}.subspan(8,wire.size()-24),
            aad(receive_direction_,kind,sequence,wire.size()-24),tag,output)){close();return false;}
        ++receive_sequence_;
        plain=std::move(output);
        return true;
    }
    bool send(int fd,std::uint8_t kind,const Bytes& plain,Clock::time_point deadline){
        Bytes wire;
        if(!seal(kind,plain,wire) || !send_frame(fd,kind,wire,deadline)){close();
        return false;
        }return true;
    }
    bool receive(int fd,std::uint8_t kind,Bytes& plain,Clock::time_point deadline){
        Bytes wire;
        if(receive_frame(fd,kind,wire,deadline,maximum_plaintext+24)!=Read::ok || !open(kind,wire,plain)){close();
        return false;
        }return true;
    }
    void close(){active_=false;
    send_key_.clear();
    receive_key_.clear();
    }
    [[nodiscard]] const Nonce& binding() const{return hash_;
    }
private:
    ChaCha20Poly1305Nonce iv(std::uint8_t direction,std::uint64_t sequence) const{
        ChaCha20Poly1305Nonce value{'A','R',1,direction};
        for(unsigned i=0;i<8;++i)value[11-i]=static_cast<std::uint8_t>(sequence>>(8*i));
        return value;
    }
    Bytes aad(std::uint8_t direction,std::uint8_t kind,std::uint64_t sequence,std::size_t length) const{
        constexpr std::string_view domain="AegisRoute/RemoteControlRecord/v1";
        Bytes value(domain.begin(),domain.end());
        value.push_back(0);
        value.push_back(direction);
        value.push_back(kind);
        value.insert(value.end(),hash_.begin(),hash_.end());
        number(value,sequence);
        number(value,length,4);
        return value;
    }
    ChaCha20Poly1305Key send_key_{},receive_key_{};
    Nonce hash_{};
    std::uint64_t send_sequence_{},receive_sequence_{};
    std::uint8_t send_direction_{},receive_direction_{};
    bool active_{};
};
inline void derive(Channel& channel,const X25519SharedSecret& x,const MlKem768SharedSecret& pq,const Bytes& authenticated,bool server){
    SecureBuffer<64> combined;
    std::copy_n(x.data(),32,combined.data());
    std::copy_n(pq.data(),32,combined.data()+32);
    const auto hash=hash_bytes(authenticated);
    HkdfSha256Key forward,reverse;
    const std::string prefix="AegisRoute/RemoteControl/v1/";
    const auto f=prefix+"client-to-server",r=prefix+"server-to-client";
    require(hkdf_sha256_derive_key({combined.data(),combined.size()},hash,
        {reinterpret_cast<const std::uint8_t*>(f.data()),f.size()},forward) &&
        hkdf_sha256_derive_key({combined.data(),combined.size()},hash,
        {reinterpret_cast<const std::uint8_t*>(r.data()),r.size()},reverse),"remote hybrid key derivation failed");
    channel.initialize(std::move(forward),std::move(reverse),hash,server);
}
using Signer=std::function<Bytes(const Bytes&)>;
inline void server_handshake(int fd,const Config& cfg,const HybridPublicKeys& server_key,
        const HybridPublicKeys& peer_key,const Signer& signer,Channel& channel,Clock::time_point deadline){
    Bytes hello;
    require(receive_frame(fd,1,hello,deadline)==Read::ok && hello.size()==32+32+1184,"invalid client hybrid hello");
    Nonce client_nonce{};
    X25519PublicKey client_x{};
    MlKem768PublicKey client_pq{};
    std::copy_n(hello.begin(),32,client_nonce.begin());
    std::copy_n(hello.begin()+32,32,client_x.begin());
    std::copy(hello.begin()+64,hello.end(),client_pq.begin());
    const auto server_nonce=nonce();
    X25519KeyPair x;
    MlKem768Ciphertext encapsulation{};
    MlKem768SharedSecret pq;
    require(x25519_generate_key_pair(x) && ml_kem_768_encapsulate(client_pq,encapsulation,pq),"server hybrid exchange failed");
    Bytes response(server_nonce.begin(),server_nonce.end());
    response.insert(response.end(),x.public_key.begin(),x.public_key.end());
    response.insert(response.end(),encapsulation.begin(),encapsulation.end());
    auto base=transcript(cfg,client_nonce,server_nonce,server_key,peer_key);
    base.insert(base.end(),hello.begin(),hello.end());
    base.insert(base.end(),response.begin(),response.end());
    const auto server_proof=signer(proof_body(base,1));
    require(server_proof.size()==signature_size,"server proof unavailable");
    Bytes signed_response=response;
    signed_response.insert(signed_response.end(),server_proof.begin(),server_proof.end());
    require(send_frame(fd,2,signed_response,deadline),"server hybrid hello send failed");
    Bytes client_proof;
    require(receive_frame(fd,3,client_proof,deadline)==Read::ok &&
        verify(peer_key,proof_body(base,2,server_proof),client_proof),"client hybrid identity proof rejected");
    X25519SharedSecret secret;
    require(x25519_derive_shared_secret(x.private_key,client_x,secret),"X25519 peer secret rejected");
    auto authenticated=proof_body(base,3,server_proof,client_proof);
    derive(channel,secret,pq,authenticated,true);
    const Bytes server_finished{'S','F',1},client_finished{'C','F',1};
    Bytes confirmation;
    require(channel.send(fd,10,server_finished,deadline) && channel.receive(fd,11,confirmation,deadline) && confirmation==client_finished,
        "remote client key confirmation failed");
}
inline void client_handshake(int fd,const Config& cfg,const Keys& keys,const HybridPublicKeys& server_key,
        Channel& channel,Clock::time_point deadline){
    const auto client_nonce=nonce();
    X25519KeyPair x;
    MlKem768KeyPair kem;
    require(x25519_generate_key_pair(x) && ml_kem_768_generate_key_pair(kem),"client hybrid key generation failed");
    Bytes hello(client_nonce.begin(),client_nonce.end());
    hello.insert(hello.end(),x.public_key.begin(),x.public_key.end());
    hello.insert(hello.end(),kem.public_key.begin(),kem.public_key.end());
    require(send_frame(fd,1,hello,deadline),"client hybrid hello send failed");
    Bytes response;
    require(receive_frame(fd,2,response,deadline)==Read::ok && response.size()==32+32+1088+signature_size,"invalid signed server hybrid hello");
    Nonce server_nonce{};
    X25519PublicKey server_x{};
    MlKem768Ciphertext encapsulation{};
    std::copy_n(response.begin(),32,server_nonce.begin());
    std::copy_n(response.begin()+32,32,server_x.begin());
    std::copy_n(response.begin()+64,1088,encapsulation.begin());
    auto base=transcript(cfg,client_nonce,server_nonce,server_key,keys.pub);
    base.insert(base.end(),hello.begin(),hello.end());
    base.insert(base.end(),response.begin(),response.begin()+1152);
    const Bytes server_proof(response.begin()+1152,response.end());
    require(verify(server_key,proof_body(base,1),server_proof),"server hybrid identity proof rejected");
    const auto client_proof=sign(keys,proof_body(base,2,server_proof));
    require(send_frame(fd,3,client_proof,deadline),"client hybrid proof send failed");
    X25519SharedSecret secret;
    MlKem768SharedSecret pq;
    require(x25519_derive_shared_secret(x.private_key,server_x,secret) && ml_kem_768_decapsulate(kem.private_key,encapsulation,pq),"client hybrid secrets rejected");
    const auto authenticated=proof_body(base,3,server_proof,client_proof);
    derive(channel,secret,pq,authenticated,false);
    const Bytes server_finished{'S','F',1},client_finished{'C','F',1};
    Bytes confirmation;
    require(channel.receive(fd,10,confirmation,deadline) && confirmation==server_finished && channel.send(fd,11,client_finished,deadline),
        "remote server key confirmation failed");
}
} // namespace aegis::control::remote
