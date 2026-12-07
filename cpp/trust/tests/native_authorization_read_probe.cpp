#include "../src/native_authorization_state.hpp"
#include <thread>

int main(int argc,char** argv){
    try{
        using namespace aegis;
        control::remote::require(argc==4 && ::geteuid()==10001,"read probe requires DB PIN GENERATION as UID 10001");
        const auto authority=control::remote::public_pin(argv[2]);
        trust::NativeAuthorizationState state(argv[1],control::remote::digest(authority),std::stoull(argv[3]));
        std::cout<<"NATIVE_AUTHORIZATION_READ_LOCK_READY\n"<<std::flush;
        std::this_thread::sleep_for(std::chrono::seconds(2));
        return 0;
    }catch(const std::exception& error){std::cerr<<error.what()<<'\n';return 1;}
}
