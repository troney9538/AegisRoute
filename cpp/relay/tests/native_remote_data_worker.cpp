#define main aegis_production_relay_main
#include "../src/main.cpp"
#undef main
#include "controller_circuit_context.hpp"
#include <aegis/control/native_boundary_peer_driver.hpp>
#include <pwd.h>

namespace nf=native_process_fixture;
namespace cf=controller_circuit_fixture;
using namespace aegis;
namespace {
void emit(const nf::Event& e){
    std::cout<<"EVENT "<<e.circuit<<" "<<e.state_size<<" "<<e.kind<<" "<<e.type<<" "<<e.ok<<"\n"<<std::flush;
}
}
int main(int argc,char** argv){
    ::alarm(900);::signal(SIGPIPE,SIG_IGN);::umask(0077);
    try{
        nf::require(argc==10,"usage: worker relay|boundary ROOT ID INSTANCE KEY_FILE LISTENER EVENTS STORAGE_POLICY SNAPSHOT");
        const auto* account=::getpwnam("aegis-relay");
        nf::require(account && ::geteuid()==account->pw_uid,"worker uses relay service UID");
        const nf::fs::path root=argv[2];
        const std::string id=argv[3],instance=argv[4];
        const int listener=::socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0);
        nf::require(listener>=0,"relay listen socket");
        const auto endpoint=control::remote::address(argv[6],7000);
        const int reuse=1;
        nf::require(::setsockopt(listener,SOL_SOCKET,SO_REUSEADDR,&reuse,sizeof(reuse))==0 &&
            ::bind(listener,reinterpret_cast<const sockaddr*>(&endpoint),sizeof(endpoint))==0 && ::listen(listener,16)==0,"relay bind/listen");
        RelaySigningKeys keys;
        nf::require(load_relay_signing_keys(argv[5],keys),"worker's own signing keys");
        nf::require(std::string_view{argv[1]}=="relay","known worker role");
        const auto env=[](const char* key,const std::string& value){nf::require(::setenv(key,value.c_str(),1)==0,"worker environment");};
        env("AEGIS_NATIVE_ROUTING","1");env("AEGIS_NATIVE_REPLAY_DATABASE",(root/"relay"/id/"allocation.db").string());
        env("AEGIS_NATIVE_STORAGE_POLICY",argv[8]);env("AEGIS_NATIVE_TRUST_AUTHORITY_PIN",(root/"authority.pub").string());
        env("AEGIS_NATIVE_TRUST_SNAPSHOT",argv[9]);env("AEGIS_NATIVE_TRUST_REPLAY_DATABASE",(root/"relay"/id/"trust.db").string());
        env("AEGIS_NATIVE_TRUST_GENERATION","1");env("AEGIS_NATIVE_TRUST_PUBLISHER_UID","10001");
        relay::NativeRuntime native;relay::NativeTrustRuntime trust;
        nf::require(native.initialize(false,false) && native.enabled() && trust.initialize(id,instance),"real relay-owned storage and Trust startup");
        NativeTrustResolver resolve=[&trust](std::string_view owner)->std::optional<NativeResolvedAdmission>{
            const auto value=trust.resolve(owner);if(!value)return std::nullopt;
            return NativeResolvedAdmission{value->relay_trust,value->initiator_id,value->initiator_keys};
        };
        NativeBoundaryResolver boundary=[&trust](auto direction,auto family){return trust.resolve_boundary(direction,family);};
        NativeAuthenticatedBoundaryResolver authenticated=[&trust](auto direction,auto family){return trust.resolve_authenticated_boundary(direction,family);};
        RelayConfig configuration;configuration.relay_id=id;
        relay::CircuitStateTable circuits;emit({.kind=0,.ok=1});
        while(true){
            sockaddr_storage peer{};socklen_t size=sizeof(peer);
            const int fd=::accept4(listener,reinterpret_cast<sockaddr*>(&peer),&size,SOCK_CLOEXEC);
            if(fd<0 && errno==EINTR)continue;
            nf::require(fd>=0 && configure_socket_timeouts(fd),"relay accept");
            protocol::SerializedHeader peek{};protocol::CellHeader header{};
            ssize_t count;
            do{count=::recv(fd,peek.data(),peek.size(),MSG_PEEK|MSG_WAITALL);}while(count<0 && errno==EINTR);
            const bool parsed=count==static_cast<ssize_t>(peek.size()) && protocol::deserialize_header(peek,header);
            const bool ok=parsed && process_connection(fd,peer,configuration,circuits,&keys,instance,&native,resolve,boundary,authenticated);
            ::close(fd);
            emit({.circuit=header.circuit_id,.state_size=circuits.size(),.kind=1,.type=static_cast<std::uint32_t>(header.message_type),.ok=ok?1U:0U});
        }
    }catch(const std::exception& error){std::cerr<<"CONTROLLER CIRCUIT WORKER FAILED: "<<error.what()<<'\n';return 1;}
}
