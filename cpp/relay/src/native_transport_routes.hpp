#pragma once
#include "tcp_endpoint.hpp"
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <map>
#include <stdexcept>

namespace aegis::relay {
inline std::string native_root_text(const char* name)
{
    const std::filesystem::path path(name?name:"");
    if(!path.is_absolute() || path.lexically_normal()!=path)throw std::runtime_error("invalid root policy path");
    int directory=::open("/",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    struct Guard{int& fd;~Guard(){if(fd>=0)::close(fd);}} guard{directory};
    struct stat info{};
    const auto safe=[&]{return directory>=0 && ::fstat(directory,&info)==0 && info.st_uid==0 && !(info.st_mode&0022);};
    if(!safe())throw std::runtime_error("unsafe policy directory");
    for(const auto& part:path.parent_path().relative_path()){
        const int next=::openat(directory,part.c_str(),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        ::close(directory);directory=next;
        if(!safe())throw std::runtime_error("unsafe policy parent");
    }
    int file=::openat(directory,path.filename().c_str(),O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    Guard file_guard{file};
    if(file<0 || ::fstat(file,&info)!=0 || !S_ISREG(info.st_mode) || info.st_uid!=0 || info.st_nlink!=1 ||
        (info.st_mode&0022) || info.st_size<=0 || info.st_size>16384)throw std::runtime_error("unsafe root policy file");
    std::string text(static_cast<std::size_t>(info.st_size),'\0');
    std::size_t offset=0;
    while(offset<text.size()){
        const auto n=::read(file,text.data()+offset,text.size()-offset);
        if(n<0 && errno==EINTR)continue;
        if(n<=0)throw std::runtime_error("truncated policy");
        offset+=static_cast<std::size_t>(n);
    }
    char extra{};if(::read(file,&extra,1)!=0)throw std::runtime_error("policy changed");
    return text;
}
inline std::map<std::string,std::string> native_fields(const std::string& text)
{
    std::map<std::string,std::string> fields;
    for(std::size_t begin=0;begin<text.size();){
        const auto end=text.find('\n',begin);
        const auto line=text.substr(begin,end==std::string::npos?text.size()-begin:end-begin);
        const auto equal=line.find('=');
        if(equal==std::string::npos || equal==0 || equal+1==line.size() ||
            line.find('\0')!=std::string::npos || line.find('\r')!=std::string::npos ||
            !fields.emplace(line.substr(0,equal),line.substr(equal+1)).second)throw std::runtime_error("invalid policy fields");
        begin=end==std::string::npos?text.size():end+1;
    }
    return fields;
}
inline std::string native_endpoint_name(const sockaddr* address)
{
    char text[INET6_ADDRSTRLEN]{};
    if(address->sa_family==AF_INET){
        const auto* a=reinterpret_cast<const sockaddr_in*>(address);
        if(!::inet_ntop(AF_INET,&a->sin_addr,text,sizeof(text)))throw std::runtime_error("invalid IPv4");
        return std::string(text)+":"+std::to_string(ntohs(a->sin_port));
    }
    const auto* a=reinterpret_cast<const sockaddr_in6*>(address);
    if(!::inet_ntop(AF_INET6,&a->sin6_addr,text,sizeof(text)))throw std::runtime_error("invalid IPv6");
    return "["+std::string(text)+"]:"+std::to_string(ntohs(a->sin6_port));
}
// Changes only the TCP dial target. Signed logical identities/endpoints and
// all native cryptographic verification stay unchanged.
inline bool native_transport_destination(const sockaddr* input,socklen_t length,TcpEndpoint& output)
{
    if(!input || !((input->sa_family==AF_INET && length==sizeof(sockaddr_in)) ||
        (input->sa_family==AF_INET6 && length==sizeof(sockaddr_in6))))return false;
    const auto* file=std::getenv("AEGIS_NATIVE_TRANSPORT_TABLE");
    if(!file){std::memcpy(&output.address,input,length);output.length=length;output.family=input->sa_family;return true;}
    try{
        const auto* mode=std::getenv("AEGIS_NATIVE_ROUTING");
        const auto* instance=std::getenv("AEGIS_RELAY_PROBE_INSTANCE_ID");
        if(!mode || std::string_view(mode)!="1" || !instance)return false;
        auto fields=native_fields(native_root_text(file));
        if(fields.at("version")!="1" || fields.at("instance")!=instance)return false;
        fields.erase("version");fields.erase("instance");
        if(fields.empty() || fields.size()>32)return false;
        for(const auto& [logical,gateway]:fields){
            TcpEndpoint a,b;
            if(!parse_tcp_endpoint(logical,a) || !parse_tcp_endpoint(gateway,b) || a.family!=b.family ||
                native_endpoint_name(reinterpret_cast<const sockaddr*>(&a.address))!=logical ||
                native_endpoint_name(reinterpret_cast<const sockaddr*>(&b.address))!=gateway)return false;
        }
        const auto found=fields.find(native_endpoint_name(input));
        return found!=fields.end() && parse_tcp_endpoint(found->second,output) && output.family==input->sa_family;
    }catch(...){return false;}
}
inline bool native_listener_policy(std::string_view relay_id,std::string_view instance)
{
    try{
        const auto* path=std::getenv("AEGIS_NATIVE_LISTENER_POLICY");
        if(!path || ::geteuid()==0)return false;
        const auto fields=native_fields(native_root_text(path));
        return fields.size()==5 && fields.at("version")=="1" && fields.at("relay_id")==relay_id &&
            fields.at("instance")==instance && fields.at("uid")==std::to_string(::geteuid()) &&
            fields.at("mode")=="authenticated-native-v1";
    }catch(...){return false;}
}
} // namespace aegis::relay
