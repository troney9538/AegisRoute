// Explicit cross-VM integration executable; production relay interlock is intact.
#define main aegis_production_client_main
#include "../../client/src/main.cpp"
#undef main
#include <aegis/control/native_boundary_delivery.hpp>
#include <aegis/control/native_boundary_peer_driver.hpp>
#include <sqlite3.h>
#include <pwd.h>
#include <thread>

namespace rm = aegis::control::remote;
using namespace aegis;
namespace {
rm::Bytes rpc(const rm::Config& cfg, const rm::Keys& keys, const rm::Request& request)
{
    const auto deadline=rm::Clock::now()+std::chrono::seconds(10);
    rm::Fd fd{::socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0)};
    rm::require(fd.value>=0,"RPC socket");
    const auto source=rm::address(cfg.source,0),target=rm::address(cfg.server,rm::port);
    rm::require(::bind(fd.value,reinterpret_cast<const sockaddr*>(&source),sizeof(source))==0,"RPC eth0 bind");
    const int result=::connect(fd.value,reinterpret_cast<const sockaddr*>(&target),sizeof(target));
    rm::require(result==0 || errno==EINPROGRESS,"RPC connect");
    pollfd event{fd.value,POLLOUT,0};
    rm::require(::poll(&event,1,5000)>0,"RPC connect deadline");
    int error{};socklen_t size=sizeof(error);
    rm::require(::getsockopt(fd.value,SOL_SOCKET,SO_ERROR,&error,&size)==0 && error==0,"RPC connect rejected");
    rm::Channel channel;
    rm::client_handshake(fd.value,cfg,keys,rm::public_pin("/etc/aegisroute/bootstrap-server/allocation.pub"),channel,deadline);
    rm::require(channel.send(fd.value,20,rm::encode_request(request),deadline) && ::shutdown(fd.value,SHUT_WR)==0,"RPC request");
    rm::Bytes response;
    rm::require(channel.receive(fd.value,21,response,deadline) && rm::eof(fd.value,deadline),"RPC response");
    return response;
}
rm::Bytes payload(const std::string& tag,const std::string& direction)
{
    const auto text="AEGIS-CROSS-VM-DATA|"+tag+"|"+direction;
    return {text.begin(),text.end()};
}
void send_cell(const RelayEndpoint& endpoint,const protocol::Cell& cell,const rm::Config& cfg)
{
    rm::Fd fd{::socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0)};
    const auto source=rm::address(cfg.source,0),target=rm::address(endpoint.address,endpoint.port);
    timeval timeout{5,0};
    rm::require(fd.value>=0 && ::setsockopt(fd.value,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout))==0 &&
        ::setsockopt(fd.value,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout))==0 &&
        ::bind(fd.value,reinterpret_cast<const sockaddr*>(&source),sizeof(source))==0 &&
        ::connect(fd.value,reinterpret_cast<const sockaddr*>(&target),sizeof(target))==0,"entry eth0 connect");
    const auto wire=protocol::serialize_cell(cell);
    rm::require(wire.success() && send_all(fd.value,wire.bytes.data(),wire.bytes.size()) &&
        ::shutdown(fd.value,SHUT_WR)==0,"entry cell send");
    // Drain EOF so each application test step follows completed native dispatch.
    std::array<std::uint8_t,64> discarded{};
    ssize_t count;
    do { count=::recv(fd.value,discarded.data(),discarded.size(),0); } while(count<0 && errno==EINTR);
    rm::require(count==0,"entry did not finish dispatch");
}
void claim(const rm::Config& cfg,const control::NativeTerminalBinding& binding)
{
    const auto path="/var/lib/"+cfg.account+"/cross-vm-terminal-replay.db";
    rm::Fd file{::open(path.c_str(),O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC,0600)};
    struct stat st{};
    rm::require(file.value>=0 && ::fstat(file.value,&st)==0 && S_ISREG(st.st_mode) &&
        st.st_uid==::geteuid() && st.st_nlink==1 && (st.st_mode&0777)==0600,"unsafe terminal replay file");
    sqlite3* raw=nullptr;
    rm::require(sqlite3_open_v2(path.c_str(),&raw,SQLITE_OPEN_READWRITE|SQLITE_OPEN_NOFOLLOW,nullptr)==SQLITE_OK,"terminal replay database open");
    std::unique_ptr<sqlite3,decltype(&sqlite3_close)> db(raw,sqlite3_close);
    rm::require(sqlite3_exec(raw,"PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS consumed_terminal(issuer TEXT,relay TEXT,circuit TEXT,generation TEXT,direction INTEGER,PRIMARY KEY(issuer,relay,circuit,generation,direction));",nullptr,nullptr,nullptr)==SQLITE_OK,"terminal replay schema");
    sqlite3_stmt* statement=nullptr;
    rm::require(sqlite3_prepare_v2(raw,"INSERT INTO consumed_terminal VALUES(?,?,?,?,?)",-1,&statement,nullptr)==SQLITE_OK,"terminal replay prepare");
    std::unique_ptr<sqlite3_stmt,decltype(&sqlite3_finalize)> query(statement,sqlite3_finalize);
    const auto circuit=std::to_string(binding.circuit_id),generation=std::to_string(binding.inventory_generation);
    rm::require(sqlite3_bind_text(statement,1,binding.issuer_key_id.c_str(),-1,SQLITE_TRANSIENT)==SQLITE_OK &&
        sqlite3_bind_text(statement,2,binding.relay_id.c_str(),-1,SQLITE_TRANSIENT)==SQLITE_OK &&
        sqlite3_bind_text(statement,3,circuit.c_str(),-1,SQLITE_TRANSIENT)==SQLITE_OK &&
        sqlite3_bind_text(statement,4,generation.c_str(),-1,SQLITE_TRANSIENT)==SQLITE_OK &&
        sqlite3_bind_int(statement,5,static_cast<int>(binding.direction))==SQLITE_OK &&
        sqlite3_step(statement)==SQLITE_DONE,"terminal authorization already consumed or persistence failed");
}
void boundary(const rm::Config& cfg,const rm::Keys& keys,const std::string& tag,const std::filesystem::path& pins)
{
    using namespace control;
    const bool exiting=cfg.role=="destination";
    const auto direction=exiting?ExtensionGrantDirection::outbound:ExtensionGrantDirection::return_path;
    const std::string label=exiting?"outbound":"return";
    rm::Fd listener{::socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0)};
    const auto local=rm::address(cfg.source,17443);
    const int reuse=1;
    rm::require(listener.value>=0 && ::setsockopt(listener.value,SOL_SOCKET,SO_REUSEADDR,&reuse,sizeof(reuse))==0 &&
        ::bind(listener.value,reinterpret_cast<const sockaddr*>(&local),sizeof(local))==0 && ::listen(listener.value,4)==0,"boundary eth0 listener");
    std::cout<<"BOUNDARY_LISTENER_READY role="<<cfg.role<<" address="<<cfg.source<<":17443\n"<<std::flush;
    const auto deadline=rm::Clock::now()+std::chrono::minutes(12);
    rm::BoundaryReply reply;
    NativeTerminalTrustContext trusted;
    while(rm::Clock::now()<deadline){
        rm::Request request{2,direction,static_cast<std::uint8_t>(exiting?3:4),rm::nonce()};
        reply=rm::decode_boundary_reply(rpc(cfg,keys,request));
        if(reply.status!=0){std::this_thread::sleep_for(std::chrono::milliseconds(250));continue;}
        const auto& b=reply.terminal.binding;
        trusted.relay={"aegis-native-issuer-v1",b.relay_id,"native-"+b.relay_id+"-v1",1,
            rm::public_pin("/etc/aegisroute/bootstrap-server/allocation.pub"),rm::public_pin(pins/"grant.pub")};
        trusted.boundary=exiting?NativeBoundary::exit:NativeBoundary::edge;
        trusted.boundary_id=cfg.peer;trusted.boundary_instance_id=exiting?"native-exit-v1":"native-edge-v1";
        trusted.boundary_address=cfg.source;trusted.boundary_port=17443;
        rm::require(rm::verify_boundary_reply(reply,request.nonce,cfg.role,cfg.peer,direction,trusted,native_credential_time()),"terminal-only independent authorization");
        break;
    }
    rm::require(reply.status==0,"boundary authorization wait expired");
    pollfd ready{listener.value,POLLIN,0};
    rm::require(::poll(&ready,1,5000)>0,"terminal relay did not connect");
    sockaddr_in peer{};socklen_t size=sizeof(peer);
    const int fd=::accept4(listener.value,reinterpret_cast<sockaddr*>(&peer),&size,SOCK_CLOEXEC);
    rm::Fd accepted{fd};
    rm::require(fd>=0 && size==sizeof(peer) && peer.sin_addr.s_addr==rm::address(cfg.server,0).sin_addr.s_addr,"boundary source rejected");
    NativeBoundaryPeerParameters parameters;
    parameters.handshake={reply.terminal,trusted,reply.terminal.binding.circuit_id,direction,keys.pub};
    parameters.relay_keys=rm::public_pin(std::filesystem::path("/etc/aegisroute/native-relays")/(trusted.relay.relay_id+".pub"));
    NativeBoundaryPeerDriver driver(std::exchange(accepted.value,-1));
    const auto authorized=[&]{return native_credential_time()<reply.expires &&
        verify_native_terminal_authorization(reply.terminal,trusted,reply.terminal.binding.circuit_id,direction,native_credential_time());};
    const auto now=native_credential_time();rm::require(reply.expires>now,"terminal release expired before handshake");
    auto session=driver.establish(parameters,keys.ed,keys.pq,native_credential_time,
        rm::Clock::now()+std::chrono::seconds(reply.expires-now),authorized);
    rm::require(bool(session),"VM boundary hybrid handshake failed");
    // Claim only after the terminal relay proves possession of its pinned key.
    claim(cfg,reply.terminal.binding);
    rm::Bytes bytes;
    rm::require(session->receive_record(bytes,std::chrono::milliseconds(7000))==NativeBoundarySession::Result::success &&
        bytes==payload(tag,label),"VM boundary exact payload mismatch");
    bytes.clear();
    rm::require(session->receive_record(bytes,std::chrono::milliseconds(7000))!=NativeBoundarySession::Result::success && bytes.empty(),"extra payload or retirement did not close boundary");
    rm::require(session->last_transport_result()==NativeTransportResult::disconnected,
        "boundary ended by timeout or revocation instead of relay disconnect");
    std::cout<<"CROSS_VM_BOUNDARY_PAYLOAD_PASS direction="<<label<<" relay="<<trusted.relay.relay_id
        <<" circuit="<<reply.terminal.binding.circuit_id<<" records=1 terminal_claim=durable\n"<<std::flush;
}
void sender(const rm::Config& cfg,const rm::Keys& keys,const std::string& tag,const std::filesystem::path& pins)
{
    rm::require(cfg.role=="client","sender must be VM client");
    std::vector<std::uint64_t> outbound;
    for(const bool returning:{false,true}){
        const std::string label=returning?"return":"outbound";
        rm::Request request{1,returning?control::ExtensionGrantDirection::return_path:control::ExtensionGrantDirection::outbound,
            static_cast<std::uint8_t>(returning?4:3),rm::nonce()};
        const auto reply=rm::decode_reply(rpc(cfg,keys,request));
        const auto authority=rm::public_pin(pins/"authority.pub");
        rm::verify_reply(reply,request,cfg,keys.pub,authority);
        const auto trust=rm::verify_trust(reply,authority,cfg.peer,keys.pub);
        const std::array<std::string,4> entries{"A1-STAGED","B1-STAGED","C1","D1"};
        const auto it=std::find(entries.begin(),entries.end(),reply.relay_ids.front());
        rm::require(it!=entries.end(),"unknown signed entry identity");
        const RelayEndpoint entry{cfg.server,static_cast<std::uint16_t>(17710+std::distance(entries.begin(),it)),*it};
        if(returning){for(auto id:reply.hop_ids)rm::require(std::find(outbound.begin(),outbound.end(),id)==outbound.end(),"return hop ID reused");}
        else outbound=reply.hop_ids;
        client::NativeClientEstablishedCircuit circuit;
        rm::require(establish_authenticated_native_client_circuit(entry,reply.credentials,reply.session,cfg.peer,keys.pub,request.direction,
            trust.relays,trust.terminal,keys.ed,keys.pq,"/etc/aegisroute/native-relays",circuit),"cross-VM recursive native establishment");
        protocol::Cell data,retirement;
        rm::require(circuit.data().build_data(payload(tag,label),data),"build onion payload");
        auto altered=data;altered.payload.back()^=1;send_cell(entry,altered,cfg);
        send_cell(entry,data,cfg);send_cell(entry,data,cfg);
        retirement.header.protocol_version=protocol::hybrid_protocol_version;
        retirement.header.message_type=protocol::MessageType::circuit_retire;
        retirement.header.circuit_id=reply.hop_ids.front();
        rm::require(circuit.data().prepare_encrypted_retirement(retirement.payload,retirement.header.sequence_number),"prepare retirement");
        auto corrupt=retirement;corrupt.payload.back()^=1;send_cell(entry,corrupt,cfg);
        send_cell(entry,retirement,cfg);send_cell(entry,data,cfg);send_cell(entry,retirement,cfg);
        std::cout<<"CROSS_VM_CLIENT_SENT direction="<<label<<" hops="<<reply.hop_ids.size()<<" session="<<reply.session<<"\n"<<std::flush;
        for(std::size_t i=0;i<reply.hop_ids.size();++i)std::cout<<"HOP "<<label<<" "<<reply.relay_ids[i]<<" "<<reply.hop_ids[i]<<"\n";
    }
}
}
int main(int argc,char** argv)
{
    ::alarm(850);::signal(SIGPIPE,SIG_IGN);::umask(0077);
    try{
        rm::require(argc==5,"usage: remote-data-peer boundary|send client|destination WINDOW_TAG ROOT_PIN_DIRECTORY");
        const auto cfg=rm::configuration(argv[2]);const auto* user=::getpwnam(cfg.account.c_str());
        rm::require(user && ::geteuid()==user->pw_uid && ::geteuid()!=0,"VM service UID required");
        const std::string tag=argv[3];
        rm::require(tag.size()==12 && std::all_of(tag.begin(),tag.end(),[](unsigned char c){return (c>='a'&&c<='f') || (c>='0'&&c<='9');}),"invalid window tag");
        rm::Keys keys;rm::load_private(keys,"/var/lib/"+cfg.account+"/identity/identity.private","/etc/aegisroute/peers/"+cfg.peer+".pub");
        if(std::string_view(argv[1])=="boundary")boundary(cfg,keys,tag,argv[4]);
        else {rm::require(std::string_view(argv[1])=="send","unknown operation");sender(cfg,keys,tag,argv[4]);}
        return 0;
    }catch(const std::exception& e){std::cerr<<"CROSS_VM_DATA_FAILED: "<<e.what()<<'\n';return 1;}
}
