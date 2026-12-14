#include "../../relay/src/tcp_connect.hpp"
#include <aegis/control/native_boundary_readiness.hpp>
#include <aegis/control/native_remote_channel.hpp>
#include <aegis/protocol/cell_serialization.hpp>
#include <aegis/protocol/serialization.hpp>
#include <sys/time.h>

namespace rm=aegis::control::remote;
int main(int argc,char** argv)
{
    try{
        using namespace aegis;
        rm::require((argc==6 || argc==7) && ::geteuid()!=0,"path-probe relay|edge|exit ID INSTANCE ROOT_PIN ENDPOINT [SOURCE_IPV4]");
        const std::string kind=argv[1];rm::require(kind=="relay" || kind=="edge" || kind=="exit" || kind=="deny","invalid proof role");
        relay::TcpEndpoint endpoint;rm::require(relay::parse_tcp_endpoint(argv[5],endpoint),"invalid endpoint");
        rm::Fd fd{::socket(endpoint.family,SOCK_STREAM|SOCK_CLOEXEC,0)};rm::require(fd.value>=0,"probe socket");
        const timeval timeout{5,0};
        rm::require(::setsockopt(fd.value,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout))==0 &&
            ::setsockopt(fd.value,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout))==0,"probe timeout");
        if(argc==7){const auto local=rm::address(argv[6],0);rm::require(endpoint.family==AF_INET &&
            ::bind(fd.value,reinterpret_cast<const sockaddr*>(&local),sizeof(local))==0,"probe source bind");}
        int error=0;
        if(!relay::connect_with_timeout(fd.value,reinterpret_cast<const sockaddr*>(&endpoint.address),endpoint.length,3000,&error))
            throw std::runtime_error("probe connect errno="+std::to_string(error)+" reason="+std::strerror(error));
        if(kind=="deny"){
            protocol::Cell denied;denied.header.protocol_version=protocol::hybrid_protocol_version;
            denied.header.message_type=protocol::MessageType::relay_data;
            denied.header.circuit_id=0x7d6b02b9ULL;denied.header.sequence_number=1;
            denied.payload.assign(33,0xa7);
            const auto rejected=protocol::serialize_cell(denied);rm::require(rejected.success(),"negative probe frame");
            std::size_t at=0;while(at<rejected.bytes.size()){
                const auto n=::send(fd.value,rejected.bytes.data()+at,rejected.bytes.size()-at,MSG_NOSIGNAL);
                if(n<0 && errno==EINTR){continue;}rm::require(n>0,"negative probe send");at+=static_cast<std::size_t>(n);
            }
            rm::require(::shutdown(fd.value,SHUT_WR)==0,"negative probe half-close");
            unsigned char byte{};const auto n=::recv(fd.value,&byte,1,0);
            rm::require(n==0 || (n<0 && errno==ECONNRESET),"unestablished data did not close/reset without a response");
            std::cout<<"NATIVE_UNESTABLISHED_REJECT_PASS endpoint="<<argv[5]<<"\n";return 0;
        }
        const auto nonce=rm::nonce();
        protocol::Cell request;request.header.message_type=protocol::MessageType::heartbeat;
        request.payload.assign(nonce.begin(),nonce.end());
        const auto wire=protocol::serialize_cell(request);rm::require(wire.success(),"probe frame");
        std::size_t offset=0;
        while(offset<wire.bytes.size()){
            const auto n=::send(fd.value,wire.bytes.data()+offset,wire.bytes.size()-offset,MSG_NOSIGNAL);
            if(n<0 && errno==EINTR){continue;}rm::require(n>0,"probe write");offset+=static_cast<std::size_t>(n);
        }
        rm::require(::shutdown(fd.value,SHUT_WR)==0,"probe half-close");
        const auto read=[&](std::span<std::uint8_t> bytes){
            std::size_t count=0;while(count<bytes.size()){
                const auto n=::recv(fd.value,bytes.data()+count,bytes.size()-count,0);
                if(n<0 && errno==EINTR){continue;}rm::require(n>0,"probe response truncated");count+=static_cast<std::size_t>(n);
            }
        };
        protocol::SerializedHeader header;read(header);protocol::CellHeader reply;
        rm::require(protocol::deserialize_header(header,reply) && reply.magic_value==protocol::magic &&
            reply.protocol_version==protocol::version && reply.message_type==protocol::MessageType::heartbeat &&
            reply.flags==0 && reply.circuit_id==0 && reply.sequence_number==0,"invalid readiness response");
        crypto::HybridSignature signature;
        rm::require(reply.payload_length==signature.ed25519.size()+signature.ml_dsa_65.size(),"invalid proof length");
        read(signature.ed25519);read(signature.ml_dsa_65);
        std::uint8_t extra{};rm::require(::recv(fd.value,&extra,1,0)==0,"trailing readiness response");
        rm::Bytes body;
        rm::require(kind=="relay"?control::encode_relay_probe_message_v1(argv[2],argv[3],nonce,body):
            control::encode_native_boundary_readiness(kind,argv[2],argv[3],nonce,body),"proof context");
        rm::require(crypto::hybrid_verify(rm::public_pin(argv[4]),body,signature),"pinned hybrid proof rejected");
        std::cout<<"NATIVE_PATH_PROOF_PASS role="<<kind<<" id="<<argv[2]<<" endpoint="<<argv[5]<<" uid="<<::geteuid()<<"\n";
        return 0;
    }catch(const std::exception& e){std::cerr<<"NATIVE_PATH_PROOF_FAILED: "<<e.what()<<"\n";return 1;}
}
