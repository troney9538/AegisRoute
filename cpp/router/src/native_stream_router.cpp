#include "native_stream_pump.hpp"
#include "../../relay/src/tcp_connect.hpp"
#include <atomic>
#include <csignal>
#include <iostream>
#include <memory>
#include <pwd.h>
#include <thread>
#include <vector>

namespace {
volatile std::sig_atomic_t running=1;
void stop(int){running=0;}
struct Fd {int value{-1};~Fd(){if(value>=0)::close(value);}};
}
int main(int argc,char** argv)
{
    try{
        const auto* user=::getpwnam("aegis-router");
        if(argc!=2 || !user || ::geteuid()!=user->pw_uid || ::geteuid()==0)throw std::runtime_error("router service UID and root config required");
        const auto fields=aegis::relay::native_fields(aegis::relay::native_root_text(argv[1]));
        if(fields.size()!=8 || fields.at("version")!="1" || fields.at("mode")!="opaque-native-v1")throw std::runtime_error("invalid router profile");
        std::size_t parsed=0;const auto lease=std::stoul(fields.at("lease_seconds"),&parsed);
        if(parsed!=fields.at("lease_seconds").size() || lease<10 || lease>300)throw std::runtime_error("invalid stream lifetime");
        aegis::relay::TcpEndpoint target;
        if(!aegis::relay::parse_tcp_endpoint(fields.at("next"),target))throw std::runtime_error("invalid fixed destination");
        std::vector<aegis::relay::TcpEndpoint> allowed;
        for(const auto& key:{"source4","source6"}){
            if(fields.at(key)=="none")continue;
            std::string_view remaining=fields.at(key);
            unsigned count=0;
            while(true){
                const auto comma=remaining.find(',');
                const auto address=std::string(remaining.substr(0,comma));
                aegis::relay::TcpEndpoint source;
                if(++count>3 || !aegis::relay::parse_tcp_endpoint(key==std::string("source4")?address+":1":"["+address+"]:1",source))throw std::runtime_error("invalid allowed source");
                allowed.push_back(source);
                if(comma==std::string_view::npos)break;
                remaining.remove_prefix(comma+1);
            }
        }
        std::vector<std::unique_ptr<Fd>> owned;
        std::vector<pollfd> listeners;
        for(const auto& key:{"listen4","listen6"}){
            if(fields.at(key)=="none")continue;
            aegis::relay::TcpEndpoint local;
            if(!aegis::relay::parse_tcp_endpoint(fields.at(key),local))throw std::runtime_error("invalid listener");
            auto fd=std::make_unique<Fd>();fd->value=::socket(local.family,SOCK_STREAM|SOCK_CLOEXEC,0);
            const int yes=1;
            if(fd->value<0 || ::setsockopt(fd->value,SOL_SOCKET,SO_REUSEADDR,&yes,sizeof(yes))!=0)throw std::runtime_error("router socket");
            if(local.family==AF_INET6 && ::setsockopt(fd->value,IPPROTO_IPV6,IPV6_V6ONLY,&yes,sizeof(yes))!=0)throw std::runtime_error("IPv6 only");
            if(::bind(fd->value,reinterpret_cast<const sockaddr*>(&local.address),local.length)!=0 || ::listen(fd->value,16)!=0)throw std::runtime_error("router bind/listen");
            listeners.push_back({fd->value,POLLIN,0});owned.push_back(std::move(fd));
        }
        if(listeners.empty() || allowed.empty())throw std::runtime_error("empty router endpoints");
        ::signal(SIGTERM,stop);::signal(SIGINT,stop);::signal(SIGPIPE,SIG_IGN);
        auto active=std::make_shared<std::atomic<unsigned>>(0);
        std::cout<<"NATIVE_STREAM_ROUTER_READY uid="<<::geteuid()<<" fixed_next="<<fields.at("next")<<"\n"<<std::flush;
        while(running){
            const int ready=::poll(listeners.data(),listeners.size(),200);
            if(ready<0){if(errno==EINTR)continue;throw std::runtime_error("router poll");}
            for(auto& listener:listeners){
                if(listener.revents&(POLLERR|POLLHUP|POLLNVAL))throw std::runtime_error("router listener error");
                if(!(listener.revents&POLLIN))continue;
                sockaddr_storage peer{};socklen_t length=sizeof(peer);
                const int fd=::accept4(listener.fd,reinterpret_cast<sockaddr*>(&peer),&length,SOCK_CLOEXEC);
                if(fd<0)continue;
                bool accepted=false;
                for(const auto& permitted:allowed){
                    if(peer.ss_family!=permitted.family)continue;
                    if(peer.ss_family==AF_INET)accepted|=reinterpret_cast<sockaddr_in*>(&peer)->sin_addr.s_addr==reinterpret_cast<const sockaddr_in*>(&permitted.address)->sin_addr.s_addr;
                    else accepted|=std::memcmp(&reinterpret_cast<sockaddr_in6*>(&peer)->sin6_addr,&reinterpret_cast<const sockaddr_in6*>(&permitted.address)->sin6_addr,sizeof(in6_addr))==0;
                }
                if(!accepted || active->load()>=32){::close(fd);continue;}
                active->fetch_add(1);
                try{
                    std::thread([fd,target,lease,active]{
                        Fd incoming{fd},outgoing{::socket(target.family,SOCK_STREAM|SOCK_CLOEXEC,0)};
                        int error=outgoing.value<0?errno:0;
                        const bool connected=outgoing.value>=0 && aegis::relay::connect_with_timeout(outgoing.value,
                            reinterpret_cast<const sockaddr*>(&target.address),target.length,3000,&error);
                        if(connected)(void)aegis::router::pump_stream(incoming.value,outgoing.value,std::chrono::seconds(lease));
                        else std::cerr<<"NATIVE_STREAM_CONNECT_FAILED errno="<<error<<" reason="<<std::strerror(error)<<"\n"<<std::flush;
                        active->fetch_sub(1);
                    }).detach();
                }catch(...){active->fetch_sub(1);::close(fd);throw;}
            }
        }
        for(unsigned i=0;active->load()!=0 && i<40;++i)std::this_thread::sleep_for(std::chrono::milliseconds(100));
        return 0;
    }catch(const std::exception& e){std::cerr<<"NATIVE_STREAM_ROUTER_FAILED: "<<e.what()<<"\n";return 1;}
}
