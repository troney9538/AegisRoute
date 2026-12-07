#include <aegis/control/native_remote_rpc.hpp>
#include <pwd.h>
#include <net/if.h>

using namespace aegis::control::remote;
namespace {
Reply fetch(const Config& cfg,const Keys& keys,const HybridPublicKeys& server,const Request& request){
    const auto deadline=Clock::now()+std::chrono::seconds(12);
    Fd socket{::socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0)};
    require(socket.value>=0,"remote socket failed");
    const auto source=address(cfg.source,0),target=address(cfg.server,port);
    require(::bind(socket.value,reinterpret_cast<const sockaddr*>(&source),sizeof(source))==0,"eth0 source address unavailable");
    const int connected=::connect(socket.value,reinterpret_cast<const sockaddr*>(&target),sizeof(target));
    require(connected==0 || errno==EINPROGRESS,"remote connect failed");
    pollfd event{socket.value,POLLOUT,0};
    require(::poll(&event,1,5000)>0,"remote connect timeout");
    int error=0;
    socklen_t size=sizeof(error);
    require(::getsockopt(socket.value,SOL_SOCKET,SO_ERROR,&error,&size)==0 && error==0,"remote connect rejected");
    Channel channel;
    client_handshake(socket.value,cfg,keys,server,channel,deadline);
    require(channel.send(socket.value,20,encode_request(request),deadline) && ::shutdown(socket.value,SHUT_WR)==0,"encrypted request send failed");
    Bytes response;
    require(channel.receive(socket.value,21,response,deadline) && eof(socket.value,deadline),"encrypted reply rejected");
    return decode_reply(response);
}
}
int main(int argc,char** argv){
    try{
        require(argc==3,"usage: native-remote-fetch client|destination ROOT_AUTHORITY_PIN");
        const auto cfg=configuration(argv[1]);
        const auto* account=::getpwnam(cfg.account.c_str());
        require(account && ::geteuid()==account->pw_uid && ::geteuid()!=0,"execute as the VM service account");
        Keys keys;
        load_private(keys,"/var/lib/"+cfg.account+"/identity/identity.private","/etc/aegisroute/peers/"+cfg.peer+".pub");
        const auto server=public_pin("/etc/aegisroute/bootstrap-server/allocation.pub");
        const auto authority=public_pin(argv[2]);
        if(cfg.role=="destination"){
            Request request{1,aegis::control::ExtensionGrantDirection::outbound,3,nonce()};
            require(fetch(cfg,keys,server,request).status==2,"destination obtained client credentials or unexpected failure");
            std::cout<<"PASS: authenticated destination is denied client allocation and credentials\n";
            return 0;
        }
        std::vector<std::uint64_t> outbound;
        std::string outbound_session;
        for(unsigned attempt=0;attempt<3;++attempt){
            const bool returning=attempt==2;
            Request request{1,returning?aegis::control::ExtensionGrantDirection::return_path:aegis::control::ExtensionGrantDirection::outbound,
                static_cast<std::uint8_t>(returning?4:3),nonce()};
            auto reply=fetch(cfg,keys,server,request);
            require(reply.status==0,"Controller not ready or authorization denied; inspect isolated server log");
            verify_reply(reply,request,cfg,keys.pub,authority);
            if(attempt==0){outbound=reply.hop_ids;outbound_session=reply.session;}
            if(attempt==1)require(reply.hop_ids==outbound && reply.session==outbound_session,"retry changed retained allocation");
            if(returning){
                require(reply.session!=outbound_session,"return session reused outbound identity");
                for(auto id:reply.hop_ids)require(std::find(outbound.begin(),outbound.end(),id)==outbound.end(),"return circuit ID reused outbound ID");
            }
            std::cout<<"PASS: encrypted "<<(returning?"return 4-hop":attempt?"outbound retry":"outbound 3-hop")
                <<" issuance; Authority, nonce, owner, boundary and retained circuit IDs verified\n";
        }
        std::cout<<"CROSS_VM_ENCRYPTED_CREDENTIAL_ISSUANCE_PASS vpn_traffic_enabled=0\n";
        return 0;
    }catch(const std::exception& error){std::cerr<<"FAIL: "<<error.what()<<'\n';return 1;}
}
