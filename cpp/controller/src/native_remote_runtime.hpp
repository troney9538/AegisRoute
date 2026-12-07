#pragma once
#include "native_credential_issuer.hpp"
#include <aegis/control/native_boundary_delivery.hpp>
#include <tuple>
#include <sstream>
#include <iomanip>
#include <optional>
namespace aegis::controller {
[[nodiscard]] inline bool remote_owner_current(const control::NativeCredentialIpcSession& owner){
    try{
        if(owner.authorized_uid!=static_cast<uid_t>(-1) || owner.initiator_id!="aegisroute-client")return false;
        const auto cfg=control::remote::configuration("client");
        return control::remote::same(owner.initiator_keys,control::remote::peer_pin(cfg));
    }catch(...){return false;
    }
}
class NativeRemoteRuntime final {
public:
    NativeRemoteRuntime(control::ControllerCircuitLifecycle& lifecycle,NativeRouteInputs& inputs,
            const control::ControllerPolicyClient& policy,NativeCredentialIssuer& issuer)
        : lifecycle_(lifecycle),inputs_(inputs),policy_(policy),issuer_(issuer){}
    [[nodiscard]] bool initialize(){
        try{
            if(::geteuid()!=10001)return false;
            for(const auto* role:{"client","destination"}){
                auto item=std::make_unique<Listener>(control::remote::configuration(role));
                (void)control::remote::peer_pin(item->cfg);
                item->fd.value=::socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
                if(item->fd.value<0)return false;
                const int reuse=1;
                if(::setsockopt(item->fd.value,SOL_SOCKET,SO_REUSEADDR,&reuse,sizeof(reuse))!=0)return false;
                const auto endpoint=control::remote::address(item->cfg.server,control::remote::port);
                if(::bind(item->fd.value,reinterpret_cast<const sockaddr*>(&endpoint),sizeof(endpoint))!=0 || ::listen(item->fd.value,8)!=0)return false;
                listeners_.push_back(std::move(item));
            }
            return true;
        }catch(...){return false;
        }
    }
    [[nodiscard]] bool poll_once(){
        using namespace control::remote;
        for(const auto& listener:listeners_){
            pollfd event{listener->fd.value,POLLIN,0};
            const int ready=::poll(&event,1,0);
            if(ready<0){if(errno==EINTR)continue;
            return false;
            }
            if(!ready)continue;
            if(event.revents&(POLLERR|POLLHUP|POLLNVAL))return false;
            sockaddr_in source{};
            socklen_t size=sizeof(source);
            Fd fd{::accept4(listener->fd.value,reinterpret_cast<sockaddr*>(&source),&size,SOCK_CLOEXEC)};
            if(fd.value<0)continue;
            if(size!=sizeof(source) || source.sin_addr.s_addr!=address(listener->cfg.source,0).sin_addr.s_addr)continue;
            try{serve(fd.value,listener->cfg);
            }catch(const std::exception&){
                std::cout<<"REMOTE_CONTROL_REJECT role="<<listener->cfg.role<<" credentials_issued=0\n"<<std::flush;
            }
        }
        return true;
    }
private:
    struct Listener {control::remote::Config cfg;
    control::remote::Fd fd;
    explicit Listener(control::remote::Config value):cfg(std::move(value)){};
    };
    struct Session {control::NativeCredentialIpcSession owner;
    std::uint64_t expires{};
    std::uint8_t hops{};
    std::optional<control::SignedNativeTerminalAuthorization> terminal;
    std::uint64_t delivery_expires{};
    };
    using Key=std::tuple<std::string,control::ExtensionGrantDirection,std::uint8_t>;
    void prune(){
        const auto now=control::native_credential_time();
        for(auto i=sessions_.begin();i!=sessions_.end();){
            if(i->second.expires<=now || !remote_owner_current(i->second.owner)){
                const auto direction=i->second.owner.direction==control::ExtensionGrantDirection::outbound?control::CircuitDirection::forward:control::CircuitDirection::return_path;
                if(lifecycle_.discard_unallocated_pending(i->second.owner.session_id,direction) || lifecycle_.retire_unactivated_native_allocation(i->second.owner.session_id,direction))i=sessions_.erase(i);
                else ++i;
            }else ++i;
        }
    }
    control::remote::Reply process(const control::remote::Config& cfg,const crypto::HybridPublicKeys& peer,const control::remote::Request& request){
        using namespace control;
        using namespace control::remote;
        Reply reply;
        reply.status=1;
        if(cfg.role!="client"){reply.status=2;
        return reply;
        }
        if(request.operation!=1 || (request.direction!=ExtensionGrantDirection::outbound && request.direction!=ExtensionGrantDirection::return_path) ||
            (request.hops!=3 && request.hops!=4)){reply.status=4;return reply;}
        prune();
        const Key key{cfg.peer,request.direction,request.hops};
        auto found=sessions_.find(key);
        const auto direction=request.direction==ExtensionGrantDirection::outbound?CircuitDirection::forward:CircuitDirection::return_path;
        if(found==sessions_.end()){
            if(sessions_.size()>=128)return reply;
            const auto random=nonce();
            std::ostringstream name;
            name<<"rns-";
            for(unsigned i=0;i<16;++i)name<<std::hex<<std::setfill('0')<<std::setw(2)<<unsigned(random[i]);
            Session value{{static_cast<uid_t>(-1),name.str(),cfg.peer,peer,request.direction},native_credential_time()+120,request.hops,std::nullopt,0};
            if(!remote_owner_current(value.owner) || !lifecycle_.create(value.owner.session_id,direction))return reply;
            found=sessions_.emplace(key,std::move(value)).first;
        }
        auto& session=found->second;
        if(!remote_owner_current(session.owner) || !same_native_credential_keys(session.owner.initiator_keys,peer) || !inputs_.current())return reply;
        auto allocation=lifecycle_.native_allocation(session.owner.session_id,direction);
        if(!allocation){
            const auto random=nonce();
            std::uint64_t id{};
            for(unsigned i=0;i<8;++i)id=(id<<8)|random[i];
            if(id==0 || !lifecycle_.allocate_native_initial(session.owner.session_id,direction,id,inputs_.evaluation(),policy_,session.hops))return reply;
            allocation=lifecycle_.native_allocation(session.owner.session_id,direction);
        }
        if(!allocation)return reply;
        NativeRouteTrustFiles trust;
        if(!issuer_.issue_authenticated(session.owner,session.expires,request.nonce,reply.credentials,&trust)){reply.status=3;
        return reply;
        }
        if(!remote_owner_current(session.owner) || session.expires<=native_credential_time()){reply.status=1;
        return reply;
        }
        reply.status=0;
        reply.request_nonce=request.nonce;
        reply.session=session.owner.session_id;
        reply.direction=request.direction;
        reply.generation=allocation->selection.inventory_generation;
        reply.expires=session.expires;
        reply.hop_ids=allocation->hop_circuit_ids;
        reply.relay_ids=allocation->selection.route.relay_ids;
        reply.trust_wires=std::move(trust.wires);
        session.terminal=reply.credentials.terminal;
        session.delivery_expires=std::min(reply.credentials.expires_at,native_credential_time()+15);
        return reply;
    }
    control::remote::BoundaryReply boundary_delivery(const control::remote::Config& cfg,
            const control::remote::Request& request){
        using namespace control;
        using namespace control::remote;
        BoundaryReply reply;
        if(request.operation!=2 || (request.hops!=3 && request.hops!=4))return reply;
        prune();
        const Key key{"aegisroute-client",request.direction,request.hops};
        const auto found=sessions_.find(key);
        if(found==sessions_.end())return reply;
        const auto& session=found->second;
        const auto now=native_credential_time();
        if(!session.terminal || session.delivery_expires<=now ||
            !boundary_recipient(cfg.role,cfg.peer,request.direction,*session.terminal) ||
            !remote_owner_current(session.owner) || !inputs_.current())return reply;
        // Re-run actual Policy, retained-allocation and current signed Trust
        // checks. Cached delivery never bypasses issuer authorization.
        NativeCredentialSet current;
        NativeRouteTrustFiles trust;
        if(!issuer_.issue_authenticated(session.owner,session.expires,request.nonce,current,&trust) ||
            !same_native_credential_keys(trust.boundary_keys,peer_pin(cfg)))return reply;
        auto binding=current.terminal.binding;
        binding.expires_at_unix_seconds=session.terminal->binding.expires_at_unix_seconds;
        if(binding!=session.terminal->binding || !inputs_.current() ||
            !remote_owner_current(session.owner))return reply;
        reply.expires=std::min({session.delivery_expires,current.expires_at,
            session.terminal->binding.expires_at_unix_seconds});
        if(reply.expires<=native_credential_time())return BoundaryReply{};
        reply.status=0;
        reply.request_nonce=request.nonce;
        reply.terminal=*session.terminal;
        return reply;
    }
    void serve(int fd,const control::remote::Config& cfg){
        using namespace control::remote;
        const auto deadline=Clock::now()+std::chrono::seconds(10);
        const auto peer=peer_pin(cfg);
        Channel channel;
        server_handshake(fd,cfg,issuer_.server_public_keys(),peer,[this](const auto& body){return issuer_.sign_remote_handshake(body);},channel,deadline);
        require(same(peer,peer_pin(cfg)),"remote pin changed during handshake");
        Bytes request;
        require(channel.receive(fd,20,request,deadline) && eof(fd,deadline),"remote encrypted request rejected");
        const auto decoded=decode_request(request);
        if(decoded.operation==2){
            const auto reply=boundary_delivery(cfg,decoded);
            require(same(peer,peer_pin(cfg)) && channel.send(fd,21,encode_boundary_reply(reply),deadline),
                "remote terminal response release failed");
            std::cout<<"REMOTE_BOUNDARY_RESULT role="<<cfg.role<<" status="<<unsigned(reply.status)
                <<" client_credentials_issued=0\n"<<std::flush;
            return;
        }
        const auto reply=process(cfg,peer,decoded);
        require(same(peer,peer_pin(cfg)) && channel.send(fd,21,encode_reply(reply),deadline),"remote response release failed");
        std::cout<<"REMOTE_CONTROL_RESULT role="<<cfg.role<<" peer="<<cfg.peer<<" status="<<unsigned(reply.status)
            <<" credentials_issued="<<(reply.status==0)<<"\n"<<std::flush;
    }
    control::ControllerCircuitLifecycle& lifecycle_;
    NativeRouteInputs& inputs_;
    const control::ControllerPolicyClient& policy_;
    NativeCredentialIssuer& issuer_;
    std::vector<std::unique_ptr<Listener>> listeners_;
    std::map<Key,Session> sessions_;
};
} // namespace aegis::controller
