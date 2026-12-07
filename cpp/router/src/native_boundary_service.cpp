#include "../../relay/src/native_transport_routes.hpp"
#include <aegis/control/native_boundary_readiness.hpp>
#include <aegis/control/native_remote_channel.hpp>
#include <aegis/protocol/cell_serialization.hpp>
#include <aegis/protocol/serialization.hpp>
#include <csignal>
#include <pwd.h>
#include <sys/time.h>
namespace rm=aegis::control::remote;
namespace {volatile std::sig_atomic_t running=1;void stop(int){running=0;}}
int main(int argc,char** argv)
{
    try{
        using namespace aegis;
        rm::require(argc==2,"boundary-service ROOT_PROFILE");
        const auto fields=relay::native_fields(relay::native_root_text(argv[1]));
        rm::require(fields.size()==9 && fields.at("version")=="1" && fields.at("mode")=="readiness-only-v1","invalid boundary profile");
        const auto* user=::getpwnam(fields.at("account").c_str());
        rm::require(user && ::geteuid()==user->pw_uid && ::geteuid()!=0,"boundary service account");
        const auto role=fields.at("role");rm::require(role=="edge" || role=="exit","boundary role");
        rm::Keys keys;rm::load_private(keys,fields.at("private"),fields.at("public"));
        relay::TcpEndpoint endpoint;rm::require(relay::parse_tcp_endpoint(fields.at("listen"),endpoint) && endpoint.family==AF_INET,"boundary IPv4 listener");
        rm::Fd listener{::socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0)};const int yes=1;
        rm::require(listener.value>=0 && ::setsockopt(listener.value,SOL_SOCKET,SO_REUSEADDR,&yes,sizeof(yes))==0 &&
            ::bind(listener.value,reinterpret_cast<const sockaddr*>(&endpoint.address),endpoint.length)==0 && ::listen(listener.value,8)==0,"boundary bind");
        ::signal(SIGTERM,stop);::signal(SIGINT,stop);::signal(SIGPIPE,SIG_IGN);
        std::cout<<"NATIVE_BOUNDARY_READY role="<<role<<" uid="<<::geteuid()<<" payload_enabled=0\n"<<std::flush;
        while(running){
            pollfd event{listener.value,POLLIN,0};const int ready=::poll(&event,1,200);
            if(ready<0){if(errno==EINTR)continue;throw std::runtime_error("boundary poll");}if(!ready)continue;
            sockaddr_in peer{};socklen_t length=sizeof(peer);
            rm::Fd fd{::accept4(listener.value,reinterpret_cast<sockaddr*>(&peer),&length,SOCK_CLOEXEC)};
            if(fd.value<0)continue;
            const auto expected=rm::address(role=="edge"?"10.51.0.1":"10.52.0.1",0);
            if(peer.sin_addr.s_addr!=expected.sin_addr.s_addr)continue;
            try{
                const timeval timeout{2,0};
                rm::require(::setsockopt(fd.value,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout))==0 &&
                    ::setsockopt(fd.value,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout))==0,"boundary deadlines");
                const auto read=[&](std::span<std::uint8_t> bytes){std::size_t offset=0;while(offset<bytes.size()){
                    const auto n=::recv(fd.value,bytes.data()+offset,bytes.size()-offset,0);
                    if(n<0 && errno==EINTR){continue;}rm::require(n>0,"incomplete boundary probe");offset+=static_cast<std::size_t>(n);
                }};
                protocol::SerializedHeader header;read(header);protocol::CellHeader request;
                rm::require(protocol::deserialize_header(header,request) && request.magic_value==protocol::magic &&
                    request.protocol_version==protocol::version && request.message_type==protocol::MessageType::heartbeat &&
                    request.flags==0 && request.circuit_id==0 && request.sequence_number==0 && request.payload_length==32,"boundary payload disabled");
                control::RelayProbeNonceV1 nonce;read(nonce);rm::Bytes body;crypto::HybridSignature signature;
                rm::require(control::encode_native_boundary_readiness(role,fields.at("identity"),fields.at("instance"),nonce,body) &&
                    crypto::hybrid_sign(keys.ed,keys.pq,body,signature),"boundary readiness signing");
                protocol::Cell reply;reply.header.message_type=protocol::MessageType::heartbeat;
                reply.payload.insert(reply.payload.end(),signature.ed25519.begin(),signature.ed25519.end());
                reply.payload.insert(reply.payload.end(),signature.ml_dsa_65.begin(),signature.ml_dsa_65.end());
                const auto wire=protocol::serialize_cell(reply);rm::require(wire.success(),"boundary response frame");
                std::size_t offset=0;while(offset<wire.bytes.size()){
                    const auto n=::send(fd.value,wire.bytes.data()+offset,wire.bytes.size()-offset,MSG_NOSIGNAL);
                    if(n<0 && errno==EINTR){continue;}rm::require(n>0,"boundary proof write");offset+=static_cast<std::size_t>(n);
                }
            }catch(const std::exception&){std::cout<<"NATIVE_BOUNDARY_REJECT role="<<role<<" payload_enabled=0\n"<<std::flush;}
        }
        return 0;
    }catch(const std::exception& e){std::cerr<<"NATIVE_BOUNDARY_START_FAILED: "<<e.what()<<"\n";return 1;}
}
