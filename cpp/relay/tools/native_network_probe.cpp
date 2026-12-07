#include "../src/tcp_connect.hpp"
#include "../src/tcp_endpoint.hpp"
#include <unistd.h>
#include <pwd.h>
#include <iostream>
#include <cstring>
#include <string>

int main(int argc,char** argv)
{
    const auto* user=::getpwnam("aegis-relay");
    if(!user || ::geteuid()!=user->pw_uid || ::geteuid()==0 || argc<3 || argc>11){
        std::cerr<<"Requires aegis-relay: native-network-probe REQUIRED_ENDPOINT ENDPOINT...\n";
        return 1;
    }
    bool local_ok=false;
    for(int i=2;i<argc;++i){
        aegis::relay::TcpEndpoint endpoint;
        if(!aegis::relay::parse_tcp_endpoint(argv[i],endpoint))return 1;
        const int fd=::socket(endpoint.family,SOCK_STREAM|SOCK_CLOEXEC,0);
        int error=fd<0?errno:0;
        const bool ok=fd>=0 && aegis::relay::connect_with_timeout(fd,
            reinterpret_cast<const sockaddr*>(&endpoint.address),endpoint.length,1000,&error);
        if(fd>=0)::close(fd);
        if(std::string(argv[i])==argv[1])local_ok=ok;
        std::cout<<"NATIVE_CONNECT endpoint="<<argv[i]<<" uid="<<::geteuid()
            <<" success="<<ok<<" errno="<<error<<" reason="<<std::strerror(error)<<"\n"<<std::flush;
    }
    return local_ok?0:1;
}
