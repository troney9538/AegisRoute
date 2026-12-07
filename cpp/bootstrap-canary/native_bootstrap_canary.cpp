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

namespace {
using namespace aegis::crypto;
using Bytes=std::vector<std::uint8_t>;
using Nonce=std::array<std::uint8_t,32>;
using Clock=std::chrono::steady_clock;
constexpr std::uint16_t port=17202;
constexpr std::size_t signature_size=64+3309;
volatile std::sig_atomic_t running=1;
void stop(int){running=0;}
void require(bool yes,const char* why){if(!yes)throw std::runtime_error(why);}
struct Fd {
    int value{-1};
    ~Fd(){if(value>=0)::close(value);}
    Fd()=default;explicit Fd(int fd):value(fd){}
    Fd(const Fd&)=delete;Fd& operator=(const Fd&)=delete;
};
struct Keys {
    Ed25519PrivateKey ed{};MlDsa65PrivateKey pq{};HybridPublicKeys pub{};
    ~Keys(){OPENSSL_cleanse(ed.data(),ed.size());}
};
struct Config { std::string role,peer,account,source,server;std::uint8_t tag; };
Config configuration(const std::string& role){
    if(role=="client")return {role,"aegisroute-client","aegis-client","10.51.0.10","10.51.0.1",1};
    if(role=="destination")return {role,"aegisroute-destination","aegis-destination","10.52.0.10","10.52.0.1",2};
    throw std::runtime_error("invalid bootstrap role");
}
Bytes root_file(const std::filesystem::path& path,std::size_t maximum){
    require(path.is_absolute() && path.lexically_normal()==path,"invalid public pin path");
    Fd directory{::open("/",O_RDONLY|O_DIRECTORY|O_CLOEXEC)};struct stat info{};
    const auto protected_entry=[&]{return ::fstat(directory.value,&info)==0 && info.st_uid==0 && !(info.st_mode&0022);};
    require(directory.value>=0 && protected_entry(),"unsafe root path");
    for(const auto& part:path.parent_path().relative_path()){
        const int next=::openat(directory.value,part.c_str(),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        require(next>=0,"public pin parent unavailable");::close(directory.value);directory.value=next;
        require(protected_entry() && S_ISDIR(info.st_mode),"untrusted public pin parent");
    }
    Fd file{::openat(directory.value,path.filename().c_str(),O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC)};
    require(file.value>=0 && ::fstat(file.value,&info)==0 && S_ISREG(info.st_mode) && info.st_uid==0 &&
        info.st_nlink==1 && !(info.st_mode&0022) && info.st_size>0 && static_cast<std::size_t>(info.st_size)<=maximum,"unsafe public pin file");
    Bytes result(static_cast<std::size_t>(info.st_size));std::size_t offset{};
    while(offset<result.size()){
        const auto n=::read(file.value,result.data()+offset,result.size()-offset);
        if(n<0 && errno==EINTR)continue;
        require(n>0,"public pin read failed");offset+=static_cast<std::size_t>(n);
    }
    std::uint8_t extra{};require(::read(file.value,&extra,1)==0,"public pin changed");return result;
}
HybridPublicKeys public_pin(const std::filesystem::path& path){
    const auto bytes=root_file(path,1984);require(bytes.size()==1984,"invalid public key size");
    HybridPublicKeys key{};std::copy_n(bytes.begin(),32,key.ed25519.begin());
    std::copy(bytes.begin()+32,bytes.end(),key.ml_dsa_65.begin());return key;
}
bool same(const HybridPublicKeys& a,const HybridPublicKeys& b){return a.ed25519==b.ed25519 && a.ml_dsa_65==b.ml_dsa_65;}
Nonce nonce(){Nonce value{};require(RAND_bytes(value.data(),value.size())==1,"nonce generation failed");return value;}
Bytes signature_bytes(const HybridSignature& signature){
    Bytes bytes(signature.ed25519.begin(),signature.ed25519.end());bytes.insert(bytes.end(),signature.ml_dsa_65.begin(),signature.ml_dsa_65.end());return bytes;
}
HybridSignature signature(std::span<const std::uint8_t> bytes){
    require(bytes.size()==signature_size,"invalid signature size");HybridSignature value{};
    std::copy_n(bytes.begin(),64,value.ed25519.begin());std::copy(bytes.begin()+64,bytes.end(),value.ml_dsa_65.begin());return value;
}
Nonce digest(const HybridPublicKeys& key){
    Bytes public_bytes(key.ed25519.begin(),key.ed25519.end());public_bytes.insert(public_bytes.end(),key.ml_dsa_65.begin(),key.ml_dsa_65.end());
    Nonce result{};unsigned size{};require(EVP_Digest(public_bytes.data(),public_bytes.size(),result.data(),&size,EVP_sha256(),nullptr)==1 && size==32,"public digest failed");return result;
}
Bytes transcript(const Config& cfg,const Nonce& client,const Nonce& server,const HybridPublicKeys& server_key,const HybridPublicKeys& peer_key){
    constexpr std::string_view domain="AegisRoute/RemoteBootstrapIdentityCanary/v1";
    Bytes body(domain.begin(),domain.end());body.push_back(0);body.push_back(cfg.tag);
    for(const auto& value:{std::string("IDENTITY_CANARY_ONLY"),std::string("aegisroute-server"),cfg.peer,cfg.source,cfg.server}){
        body.push_back(static_cast<std::uint8_t>(value.size()));body.insert(body.end(),value.begin(),value.end());
    }
    body.push_back(static_cast<std::uint8_t>(port>>8));body.push_back(static_cast<std::uint8_t>(port));
    body.insert(body.end(),client.begin(),client.end());body.insert(body.end(),server.begin(),server.end());
    for(const auto& key:{server_key,peer_key}){const auto hash=digest(key);body.insert(body.end(),hash.begin(),hash.end());}
    return body;
}
Bytes proof_body(const Bytes& transcript_body,std::uint8_t phase,const Bytes& server_proof={},const Bytes& client_proof={}){
    Bytes bytes=transcript_body;bytes.push_back(phase);bytes.insert(bytes.end(),server_proof.begin(),server_proof.end());
    bytes.insert(bytes.end(),client_proof.begin(),client_proof.end());return bytes;
}
Bytes sign(const Keys& keys,const Bytes& bytes){HybridSignature out{};require(hybrid_sign(keys.ed,keys.pq,bytes,out),"hybrid signing failed");return signature_bytes(out);}
bool verify(const HybridPublicKeys& key,const Bytes& body,const Bytes& bytes){return bytes.size()==signature_size && hybrid_verify(key,body,signature(bytes));}
void load_private(Keys& keys,const std::filesystem::path& path,const std::filesystem::path& pin){
    require(path.is_absolute() && std::filesystem::canonical(path)==path,"invalid private key path");
    struct stat info{};
    require(::lstat(path.parent_path().c_str(),&info)==0 && S_ISDIR(info.st_mode) && info.st_uid==::geteuid() &&
        (info.st_mode&07777)==0700,"private key parent must be service-owned mode 0700");
    Fd file{::open(path.c_str(),O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC)};
    require(file.value>=0 && ::fstat(file.value,&info)==0 && S_ISREG(info.st_mode) && info.st_uid==::geteuid() &&
        info.st_nlink==1 && (info.st_mode&07777)==0600 && info.st_size==4064,"unsafe private key file");
    for(auto bytes:{std::span<std::uint8_t>{keys.ed},std::span<std::uint8_t>{keys.pq.data(),keys.pq.size()}}){
        while(!bytes.empty()){
            const auto n=::read(file.value,bytes.data(),bytes.size());if(n<0 && errno==EINTR)continue;
            require(n>0,"private key read failed");bytes=bytes.subspan(static_cast<std::size_t>(n));
        }
    }
    std::uint8_t extra{};require(::read(file.value,&extra,1)==0,"private key changed during read");
    keys.pub=public_pin(pin);const auto challenge=nonce();const Bytes body(challenge.begin(),challenge.end());
    require(verify(keys.pub,body,sign(keys,body)),"private key does not match pinned identity");
}
enum class Read { ok,closed,error };
Read read_exact(int fd,std::span<std::uint8_t> bytes,Clock::time_point deadline){
    const auto wanted=bytes.size();
    while(!bytes.empty()){
        if(Clock::now()>=deadline)return Read::error;
        pollfd p{fd,POLLIN,0};const int ready=::poll(&p,1,100);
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
bool send_all(int fd,std::span<const std::uint8_t> bytes,Clock::time_point deadline){
    while(!bytes.empty()){
        if(Clock::now()>=deadline)return false;
        pollfd p{fd,POLLOUT,0};const int ready=::poll(&p,1,100);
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
bool send_frame(int fd,std::uint8_t type,const Bytes& body,Clock::time_point deadline){
    if(body.size()>8192)return false;
    Bytes header{'A','G','B','P',1,type};
    for(int shift=24;shift>=0;shift-=8)header.push_back(static_cast<std::uint8_t>(body.size()>>shift));
    return send_all(fd,header,deadline) && send_all(fd,body,deadline);
}
Read receive_frame(int fd,std::uint8_t type,Bytes& bytes,Clock::time_point deadline){
    std::array<std::uint8_t,10> header{};const auto result=read_exact(fd,header,deadline);if(result!=Read::ok)return result;
    if(!std::equal(header.begin(),header.begin()+4,std::array<std::uint8_t,4>{'A','G','B','P'}.begin()) || header[4]!=1 || header[5]!=type)return Read::error;
    std::size_t length{};for(unsigned i=6;i<10;++i)length=(length<<8)|header[i];
    if(length==0 || length>8192)return Read::error;
    bytes.resize(length);return read_exact(fd,bytes,deadline);
}
bool eof(int fd,Clock::time_point deadline){std::array<std::uint8_t,1> byte{};return read_exact(fd,byte,deadline)==Read::closed;}
sockaddr_in address(const std::string& ip,std::uint16_t number){
    sockaddr_in result{};result.sin_family=AF_INET;result.sin_port=htons(number);
    require(::inet_pton(AF_INET,ip.c_str(),&result.sin_addr)==1,"invalid fixed lab address");return result;
}
bool serve_connection(int fd,const Config& cfg,const Keys& keys,const HybridPublicKeys& peer_key){
    const auto deadline=Clock::now()+std::chrono::seconds(5);Bytes hello;
    if(receive_frame(fd,1,hello,deadline)!=Read::ok || hello.size()!=32)return false;
    Nonce client{};std::copy(hello.begin(),hello.end(),client.begin());const auto server=nonce();
    const auto base=transcript(cfg,client,server,keys.pub,peer_key);const auto server_proof=sign(keys,proof_body(base,1));
    Bytes challenge(server.begin(),server.end());challenge.insert(challenge.end(),server_proof.begin(),server_proof.end());
    Bytes peer_proof;
    if(!send_frame(fd,2,challenge,deadline) || receive_frame(fd,3,peer_proof,deadline)!=Read::ok ||
        !eof(fd,deadline) || !verify(peer_key,proof_body(base,2,server_proof),peer_proof))return false;
    if(!same(peer_key,public_pin("/etc/aegisroute/remote-peers/"+cfg.peer+".pub")) ||
        !same(keys.pub,public_pin("/etc/aegisroute/native-issuers/allocation.pub")))return false;
    return send_frame(fd,4,sign(keys,proof_body(base,3,server_proof,peer_proof)),deadline);
}
void listen(const Config& cfg){
    require(::geteuid()==10001,"listener must run as aegis-control UID 10001");Keys keys;
    load_private(keys,"/var/lib/aegis-control/native-issuers/allocation/issuer.private","/etc/aegisroute/native-issuers/allocation.pub");
    const auto peer_key=public_pin("/etc/aegisroute/remote-peers/"+cfg.peer+".pub");
    Fd listener{::socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0)};
    require(listener.value>=0,"listener socket failed");const auto local=address(cfg.server,port);
    const int reuse=1;require(::setsockopt(listener.value,SOL_SOCKET,SO_REUSEADDR,&reuse,sizeof(reuse))==0,"listener option failed");
    require(::bind(listener.value,reinterpret_cast<const sockaddr*>(&local),sizeof(local))==0 && ::listen(listener.value,8)==0,"canary bind/listen failed");
    std::cout<<"BOOTSTRAP_LISTEN role="<<cfg.role<<" address="<<cfg.server<<" port="<<port<<" uid="<<::geteuid()<<" identity_canary_only=1\n";
    const auto finish=Clock::now()+std::chrono::seconds(1200);
    while(running && Clock::now()<finish){
        pollfd p{listener.value,POLLIN,0};const auto ready=::poll(&p,1,250);
        if(ready<0 && errno==EINTR)continue;
        require(ready>=0,"listener poll failed");if(!ready)continue;
        sockaddr_in remote{};socklen_t size=sizeof(remote);Fd connection{::accept4(listener.value,reinterpret_cast<sockaddr*>(&remote),&size,SOCK_CLOEXEC)};
        if(connection.value<0)continue;
        const auto expected=address(cfg.source,0);bool authenticated=false;
        if(size==sizeof(remote) && remote.sin_addr.s_addr==expected.sin_addr.s_addr){
            try{authenticated=serve_connection(connection.value,cfg,keys,peer_key);}catch(...){authenticated=false;}
        }
        std::cout<<"BOOTSTRAP_RESULT role="<<cfg.role<<" peer="<<cfg.peer<<" authenticated="<<authenticated<<" credentials_issued=0\n";
    }
}
enum class Probe { normal,tamper_ed,tamper_pq,wrong_role,replay,wrong_server };
Bytes exchange(const Config& cfg,const Keys& keys,const HybridPublicKeys& server_key,Probe mode,const Bytes& old={}){
    Fd fd{::socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0)};require(fd.value>=0,"client socket failed");
    const auto source=address(cfg.source,0),server=address(cfg.server,port);
    require(::bind(fd.value,reinterpret_cast<const sockaddr*>(&source),sizeof(source))==0,"cannot bind VM lab IPv4");
    const auto connected=::connect(fd.value,reinterpret_cast<const sockaddr*>(&server),sizeof(server));
    require(connected==0 || errno==EINPROGRESS,"lab connection failed");
    pollfd event{fd.value,POLLOUT,0};require(::poll(&event,1,5000)>0,"lab connection timed out");
    int error{};socklen_t length=sizeof(error);require(::getsockopt(fd.value,SOL_SOCKET,SO_ERROR,&error,&length)==0 && error==0,"lab connection unavailable");
    const auto deadline=Clock::now()+std::chrono::seconds(5);const auto client=nonce();Bytes challenge;
    require(send_frame(fd.value,1,Bytes(client.begin(),client.end()),deadline) && receive_frame(fd.value,2,challenge,deadline)==Read::ok &&
        challenge.size()==32+signature_size,"server challenge unavailable");
    Nonce server_nonce{};std::copy_n(challenge.begin(),32,server_nonce.begin());
    const Bytes server_proof(challenge.begin()+32,challenge.end());auto expected_key=server_key;
    if(mode==Probe::wrong_server)expected_key.ed25519[0]^=1;
    const auto base=transcript(cfg,client,server_nonce,expected_key,keys.pub);
    const auto valid=verify(expected_key,proof_body(base,1),server_proof);
    if(mode==Probe::wrong_server){require(!valid,"substituted server key accepted");return {};}
    require(valid,"pinned server hybrid proof rejected");
    auto body=proof_body(base,2,server_proof);
    if(mode==Probe::wrong_role)body=proof_body(transcript(configuration(cfg.role=="client"?"destination":"client"),client,server_nonce,server_key,keys.pub),2,server_proof);
    auto proof=mode==Probe::replay?old:sign(keys,body);
    if(mode==Probe::tamper_ed)proof[0]^=1;
    if(mode==Probe::tamper_pq)proof[64]^=1;
    require(send_frame(fd.value,3,proof,deadline) && ::shutdown(fd.value,SHUT_WR)==0,"peer proof send failed");
    Bytes receipt;const auto status=receive_frame(fd.value,4,receipt,deadline);
    if(mode!=Probe::normal){require(status==Read::closed,"invalid peer proof was accepted or did not close cleanly");return {};}
    require(status==Read::ok && verify(server_key,proof_body(base,3,server_proof,proof),receipt) && eof(fd.value,deadline),"server completion receipt rejected");
    require(same(server_key,public_pin("/etc/aegisroute/bootstrap-server/allocation.pub")) &&
        same(keys.pub,public_pin("/etc/aegisroute/peers/"+cfg.peer+".pub")),"public pin changed during bootstrap");return proof;
}
void probe(const Config& cfg){
    const auto conf_bytes=root_file("/etc/aegisroute/peers/"+cfg.peer+".conf",4096);
    const std::string conf(conf_bytes.begin(),conf_bytes.end());
    require(conf.find("role="+cfg.role+"\n")!=std::string::npos && conf.find("local_uid="+std::to_string(::geteuid())+"\n")!=std::string::npos && ::geteuid()!=0,
        "probe must run as its registered VM service account");
    Keys keys;load_private(keys,"/var/lib/"+cfg.account+"/identity/identity.private","/etc/aegisroute/peers/"+cfg.peer+".pub");
    const auto server_key=public_pin("/etc/aegisroute/bootstrap-server/allocation.pub");
    const auto old=exchange(cfg,keys,server_key,Probe::normal);std::cout<<"PASS: mutual pinned hybrid identity proof over eth0 lab IPv4\n";
    exchange(cfg,keys,server_key,Probe::replay,old);std::cout<<"PASS: captured peer proof rejected under a fresh server nonce\n";
    exchange(cfg,keys,server_key,Probe::tamper_ed);exchange(cfg,keys,server_key,Probe::tamper_pq);
    std::cout<<"PASS: altered Ed25519 and ML-DSA-65 proofs rejected\n";
    exchange(cfg,keys,server_key,Probe::wrong_role);std::cout<<"PASS: cross-role proof rejected\n";
    exchange(cfg,keys,server_key,Probe::wrong_server);std::cout<<"PASS: substituted expected server key rejected before peer proof\n";
    exchange(cfg,keys,server_key,Probe::normal);std::cout<<"PASS: valid bootstrap succeeds after rejected attempts\n";
    std::cout<<"CROSS_VM_IDENTITY_BOOTSTRAP_PASS role="<<cfg.role<<" uid="<<::geteuid()<<" credentials_issued=0 vpn_traffic_enabled=0\n";
}
void self_test(){
    Ed25519KeyPair ed{};MlDsa65KeyPair pq{};require(ed25519_generate_key_pair(ed) && ml_dsa_65_generate_key_pair(pq),"self-test key generation failed");
    Keys keys;keys.ed=ed.private_key;keys.pq=std::move(pq.private_key);keys.pub={ed.public_key,pq.public_key};OPENSSL_cleanse(ed.private_key.data(),ed.private_key.size());
    const auto client=nonce(),server=nonce();const auto base=transcript(configuration("client"),client,server,keys.pub,keys.pub);
    const auto signed_body=proof_body(base,1),proof=sign(keys,signed_body);require(verify(keys.pub,signed_body,proof),"valid self-test proof failed");
    require(!verify(keys.pub,proof_body(base,2),proof),"phase substitution accepted");
    require(!verify(keys.pub,proof_body(transcript(configuration("destination"),client,server,keys.pub,keys.pub),1),proof),"role substitution accepted");
    require(!verify(keys.pub,proof_body(transcript(configuration("client"),client,nonce(),keys.pub,keys.pub),1),proof),"nonce replay accepted");
    auto bad=proof;bad[0]^=1;require(!verify(keys.pub,signed_body,bad),"tampered Ed25519 accepted");bad=proof;bad[64]^=1;
    require(!verify(keys.pub,signed_body,bad),"tampered ML-DSA accepted");
    int sockets[2]{};require(::socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,sockets)==0,"framing socketpair failed");Fd a{sockets[0]},b{sockets[1]};
    const auto deadline=Clock::now()+std::chrono::seconds(1);Bytes header{'A','G','B','P',1,1,0,1,0,0},out;
    require(send_all(a.value,header,deadline) && receive_frame(b.value,1,out,deadline)==Read::error && out.empty(),"oversized frame allocated/accepted");
    std::cout<<"BOOTSTRAP CRYPTO DOMAIN / REPLAY / SIGNATURE / FRAME-BOUND SELF-TEST PASS\n";
}
}
int main(int argc,char** argv){
    std::cout<<std::unitbuf;
    try{
        if(argc==2 && std::string(argv[1])=="self-test"){self_test();return 0;}
        require(argc==3,"usage: native-bootstrap-canary self-test | listen|probe client|destination");
        std::signal(SIGTERM,stop);std::signal(SIGINT,stop);const auto cfg=configuration(argv[2]);
        const std::string command=argv[1];if(command=="listen")listen(cfg);else if(command=="probe")probe(cfg);else require(false,"invalid command");return 0;
    }catch(const std::exception& e){std::cerr<<"BOOTSTRAP FAILED: "<<e.what()<<'\n';return 1;}
}
