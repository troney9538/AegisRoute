#pragma once
#include <array>
#include <chrono>
#include <cerrno>
#include <cstdint>
#include <poll.h>
#include <sys/socket.h>

namespace aegis::router {
// Bounded bidirectional buffering, write backpressure and independent half-close.
// No application records, private keys or plaintext are interpreted here.
inline bool pump_stream(int left,int right,std::chrono::milliseconds duration,
    std::uint64_t maximum_bytes=1073741824)
{
    struct Direction {
        int source,target;
        std::array<unsigned char,65536> data{};
        std::size_t begin{},end{};
        bool eof{},shutdown{};
    };
    Direction directions[2]{{left,right},{right,left}};
    const auto deadline=std::chrono::steady_clock::now()+duration;
    std::uint64_t transferred=0;
    while(std::chrono::steady_clock::now()<deadline){
        bool done=true;
        pollfd events[2]{{left,0,0},{right,0,0}};
        for(unsigned i=0;i<2;++i){
            auto& d=directions[i];
            if(d.begin==d.end){d.begin=d.end=0;}
            if(d.eof && d.begin==d.end && !d.shutdown){
                if(::shutdown(d.target,SHUT_WR)!=0 && errno!=ENOTCONN)return false;
                d.shutdown=true;
            }
            if(!d.shutdown)done=false;
            if(!d.eof && d.end<d.data.size())events[i].events|=POLLIN;
            if(d.begin<d.end)events[1-i].events|=POLLOUT;
        }
        if(done)return true;
        const int ready=::poll(events,2,100);
        if(ready<0){if(errno==EINTR)continue;return false;}
        for(unsigned i=0;i<2;++i){
            auto& d=directions[i];
            if(events[i].revents&POLLNVAL)return false;
            if(!d.eof && d.end<d.data.size() && (events[i].revents&(POLLIN|POLLHUP|POLLERR))){
                const auto n=::recv(d.source,d.data.data()+d.end,d.data.size()-d.end,MSG_DONTWAIT);
                if(n==0)d.eof=true;
                else if(n>0){
                    const auto size=static_cast<std::size_t>(n);
                    if(size>maximum_bytes-transferred)return false;
                    transferred+=size;d.end+=size;
                }else if(errno!=EINTR && errno!=EAGAIN && errno!=EWOULDBLOCK)return false;
            }
            if(d.begin<d.end && (events[1-i].revents&(POLLOUT|POLLHUP|POLLERR))){
                const auto n=::send(d.target,d.data.data()+d.begin,d.end-d.begin,MSG_DONTWAIT|MSG_NOSIGNAL);
                if(n>0)d.begin+=static_cast<std::size_t>(n);
                else if(n==0 || (errno!=EINTR && errno!=EAGAIN && errno!=EWOULDBLOCK))return false;
            }
        }
    }
    return false;
}
} // namespace aegis::router
