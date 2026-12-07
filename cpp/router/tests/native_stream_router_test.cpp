#include "../src/native_stream_pump.hpp"
#include "../../relay/src/native_transport_routes.hpp"
#include <aegis/control/native_boundary_readiness.hpp>
#include <aegis/crypto/hybrid_signature.hpp>
#include <csignal>
#include <cstdlib>
#include <iostream>
#include <thread>
#include <vector>

namespace {
void require(bool ok,const char* text){if(!ok){std::cerr<<"FAIL: "<<text<<"\n";std::exit(1);}}
void send(int fd,const std::vector<unsigned char>& bytes){
    std::size_t at=0;while(at<bytes.size()){
        const auto n=::send(fd,bytes.data()+at,bytes.size()-at,MSG_NOSIGNAL);
        if(n<0 && errno==EINTR){continue;}require(n>0,"test write");at+=static_cast<std::size_t>(n);
    }
}
std::vector<unsigned char> read(int fd){
    std::vector<unsigned char> bytes;std::array<unsigned char,4093> buffer;
    while(true){const auto n=::recv(fd,buffer.data(),buffer.size(),0);
        if(n<0 && errno==EINTR){continue;}require(n>=0,"test read");if(n==0)return bytes;
        bytes.insert(bytes.end(),buffer.begin(),buffer.begin()+n);
    }
}
}
int main(){
    ::signal(SIGPIPE,SIG_IGN);
    int left[2],right[2];require(::socketpair(AF_UNIX,SOCK_STREAM,0,left)==0 && ::socketpair(AF_UNIX,SOCK_STREAM,0,right)==0,"socket pairs");
    int small=1024;require(::setsockopt(left[1],SOL_SOCKET,SO_SNDBUF,&small,sizeof(small))==0 &&
        ::setsockopt(right[0],SOL_SOCKET,SO_SNDBUF,&small,sizeof(small))==0,"small write buffers");
    std::vector<unsigned char> payload(1024*1024);for(std::size_t i=0;i<payload.size();++i)payload[i]=static_cast<unsigned char>(i%251);
    bool passed=false;
    std::thread router([&]{passed=aegis::router::pump_stream(left[1],right[0],std::chrono::seconds(10));::close(left[1]);::close(right[0]);});
    std::thread peer([&]{auto bytes=read(right[1]);require(bytes==payload,"request byte preservation under backpressure");
        for(auto& byte:bytes){byte^=0xa5;}send(right[1],bytes);require(::shutdown(right[1],SHUT_WR)==0,"server half close");::close(right[1]);});
    send(left[0],payload);require(::shutdown(left[0],SHUT_WR)==0,"client half close");
    auto response=read(left[0]);::close(left[0]);for(auto& byte:payload){byte^=0xa5;}
    require(response==payload,"reply survives client half close");peer.join();router.join();require(passed,"duplex pump completes");
    require(::socketpair(AF_UNIX,SOCK_STREAM,0,left)==0 && ::socketpair(AF_UNIX,SOCK_STREAM,0,right)==0,"deadline sockets");
    require(!aegis::router::pump_stream(left[1],right[0],std::chrono::milliseconds(70)),"idle deadline enforced");
    for(int fd:{left[0],left[1],right[0],right[1]})::close(fd);
    require(::socketpair(AF_UNIX,SOCK_STREAM,0,left)==0 && ::socketpair(AF_UNIX,SOCK_STREAM,0,right)==0,"budget sockets");
    send(left[0],std::vector<unsigned char>(100,7));
    require(!aegis::router::pump_stream(left[1],right[0],std::chrono::seconds(1),64),"byte budget enforced");
    for(int fd:{left[0],left[1],right[0],right[1]})::close(fd);
    bool rejected=false;try{(void)aegis::relay::native_fields("version=1\nversion=2\n");}catch(...){rejected=true;}
    require(rejected,"duplicate root policy field rejected");
    using namespace aegis;
    crypto::Ed25519KeyPair ed;crypto::MlDsa65KeyPair pq;
    require(crypto::ed25519_generate_key_pair(ed) && crypto::ml_dsa_65_generate_key_pair(pq),"hybrid test identity");
    control::RelayProbeNonceV1 nonce{};nonce[0]=9;
    std::vector<std::uint8_t> body,other;crypto::HybridSignature signature;
    require(control::encode_native_boundary_readiness("exit","destination","exit-v1",nonce,body) &&
        crypto::hybrid_sign(ed.private_key,pq.private_key,body,signature),"boundary proof");
    require(control::encode_native_boundary_readiness("edge","destination","exit-v1",nonce,other) &&
        !crypto::hybrid_verify({ed.public_key,pq.public_key},other,signature),"cross-role boundary proof rejected");
    nonce[1]^=1;require(control::encode_native_boundary_readiness("exit","destination","exit-v1",nonce,other) &&
        !crypto::hybrid_verify({ed.public_key,pq.public_key},other,signature),"readiness nonce replay rejected");
    OPENSSL_cleanse(ed.private_key.data(),ed.private_key.size());
    std::cout<<"NATIVE STREAM BACKPRESSURE / HALF-CLOSE / LIMITS / BOUNDARY PROOF TESTS PASS\n";
    return 0;
}
