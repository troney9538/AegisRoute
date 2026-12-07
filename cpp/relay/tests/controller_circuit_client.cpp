#define main aegis_production_client_main
#include "../../client/src/main.cpp"
#undef main
#include "controller_circuit_context.hpp"
#include <pwd.h>

namespace nf=native_process_fixture;
namespace cf=controller_circuit_fixture;
using namespace aegis;
namespace {
void send_cell(const RelayEndpoint& endpoint,const protocol::Cell& cell){
    control::remote::Fd fd{::socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0)};
    nf::require(fd.value>=0,"client socket");
    const auto address=control::remote::address(endpoint.address,endpoint.port);
    nf::require(::connect(fd.value,reinterpret_cast<const sockaddr*>(&address),sizeof(address))==0,"entry connect");
    const auto wire=protocol::serialize_cell(cell);
    nf::require(wire.success() && send_all(fd.value,wire.bytes.data(),wire.bytes.size()),"entry cell send");
    ::shutdown(fd.value,SHUT_WR);
}
}
int main(int argc,char** argv){
    ::alarm(45);::signal(SIGPIPE,SIG_IGN);::umask(0077);
    try{
        nf::require(argc==7,"usage: client describe|run ROOT EXPECT_SESSION DIRECTION EVENTS COMMANDS");
        const auto* account=::getpwnam("aegis-client");
        nf::require(account && ::geteuid()==account->pw_uid && ::geteuid()!=0,"client service UID");
        const nf::fs::path root=argv[2];
        const auto credentials=nf::load_credentials(root);
        const std::string direction=argv[4];
        nf::require(credentials.session_id==argv[3] && (direction=="outbound" || direction=="return") &&
            credentials.direction==(direction=="outbound"?control::ExtensionGrantDirection::outbound:control::ExtensionGrantDirection::return_path),"expected Controller session/direction");
        const auto view=cf::trust(root,credentials);
        const auto ids=cf::relay_ids(credentials);
        if(std::string_view{argv[1]}=="describe"){
            for(std::size_t i=0;i<ids.size();++i)std::cout<<"HOP="<<ids[i]<<","<<cf::hop_id(credentials,i)<<"\n";
            return 0;
        }
        nf::require(std::string_view{argv[1]}=="run","known client operation");
        const int events=std::stoi(argv[5]),commands=std::stoi(argv[6]);
        control::remote::Keys keys;
        control::remote::load_private(keys,"/var/lib/aegis-client/identity/identity.private","/etc/aegisroute/native-clients/aegis-client.pub");
        std::ifstream mapping(root/"relay-addresses");
        std::string id,address,entry_address;
        while(mapping>>id>>address)if(id==ids.front())entry_address=address;
        nf::require(!entry_address.empty(),"entry endpoint from signed test inventory");
        const RelayEndpoint entry{entry_address,7000,ids.front()};
        client::NativeClientEstablishedCircuit circuit;
        nf::require(establish_authenticated_native_client_circuit(entry,credentials,argv[3],"aegis-client",keys.pub,credentials.direction,
            view.relays,view.terminal,keys.ed,keys.pq,"/etc/aegisroute/native-relays",circuit),"actual recursive native establishment from Controller credentials");
        nf::require(circuit.active() && circuit.data().hop_count()==ids.size(),"full native path owned by client");
        nf::emit(events,{.circuit=cf::hop_id(credentials,0),.state_size=ids.size(),.kind=10,.ok=1});
        protocol::Cell data,retirement;
        nf::require(circuit.data().build_data(cf::payload,data),"onion payload");
        for(unsigned action=1;action<=6;++action){
            std::uint8_t command{};ssize_t read;
            do{read=::read(commands,&command,1);}while(read<0 && errno==EINTR);
            nf::require(read==1 && command==action,"ordered parent test command");
            if(action==1){auto altered=data;altered.payload.back()^=1;send_cell(entry,altered);}
            if(action==2 || action==3)send_cell(entry,data);
            if(action==4){
                retirement.header.protocol_version=protocol::hybrid_protocol_version;retirement.header.message_type=protocol::MessageType::circuit_retire;
                retirement.header.circuit_id=cf::hop_id(credentials,0);
                nf::require(circuit.data().prepare_encrypted_retirement(retirement.payload,retirement.header.sequence_number) && !circuit.active(),"client retirement clears keys");
                auto altered=retirement;altered.payload.back()^=1;send_cell(entry,altered);
            }
            if(action==5)send_cell(entry,retirement);
            if(action==6){send_cell(entry,data);send_cell(entry,retirement);}
            nf::emit(events,{.kind=10+action,.ok=1});
        }
        return 0;
    }catch(const std::exception& error){std::cerr<<"CONTROLLER CIRCUIT CLIENT FAILED: "<<error.what()<<'\n';return 1;}
}
