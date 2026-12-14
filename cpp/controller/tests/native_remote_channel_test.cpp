#include <aegis/control/native_remote_rpc.hpp>
#include <thread>
#include <atomic>
#include <iostream>
using namespace aegis::control::remote;
namespace {
void generate(Keys& keys){
    Ed25519KeyPair ed;
    MlDsa65KeyPair pq;
    require(ed25519_generate_key_pair(ed) && ml_dsa_65_generate_key_pair(pq),"test key generation failed");
    keys.ed=ed.private_key;
    keys.pq=std::move(pq.private_key);
    keys.pub={ed.public_key,pq.public_key};
    OPENSSL_cleanse(ed.private_key.data(),ed.private_key.size());
}
void traffic_pair(Channel& client,Channel& server,const Nonce& binding){
    HkdfSha256Key f1,r1,f2,r2;
    require(RAND_bytes(f1.data(),f1.size())==1 && RAND_bytes(r1.data(),r1.size())==1,"test traffic key generation failed");
    std::copy_n(f1.data(),32,f2.data());
    std::copy_n(r1.data(),32,r2.data());
    client.initialize(std::move(f1),std::move(r1),binding,false);
    server.initialize(std::move(f2),std::move(r2),binding,true);
}
}
int main(){
    try{
        const Bytes payload{'p','r','i','v','a','t','e','-','r','o','u','t','e','-','m','e','t','a','d','a','t','a'};
        {
            Channel client,server;
            traffic_pair(client,server,nonce());
            Bytes wire,out;
            require(client.seal(20,payload,wire) && std::search(wire.begin(),wire.end(),payload.begin(),payload.end())==wire.end() &&
                server.open(20,wire,out) && out==payload,"record confidentiality/round trip failed");
            require(!server.open(20,wire,out),"record replay accepted");
        }
        for(unsigned test=0;test<3;++test){
            Channel client,server;
            traffic_pair(client,server,nonce());
            Bytes wire,out{99};
            require(client.seal(20,payload,wire),"record seal failed");
            if(test==0)wire.back()^=1;
            const bool accepted=test==2?client.open(20,wire,out):server.open(test==1?21:20,wire,out);
            require(!accepted && out==Bytes{99},"tampered, wrong-type or reflected record accepted");
        }
        std::cout<<"PASS: encrypted records preserve confidentiality and reject replay, tampering, wrong types and reflection\n";
        Keys server_keys,client_keys;
        generate(server_keys);
        generate(client_keys);
        Bytes captured;
        Nonce first_binding{};
        for(unsigned attempt=0;attempt<2;++attempt){
            int sockets[2];
            require(::socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,sockets)==0,"test socketpair failed");
            Fd server_fd{sockets[0]},client_fd{sockets[1]};
            std::atomic<bool> passed{false};
            const auto cfg=configuration("client");
            std::thread server([&]{
                try{
                    const auto deadline=Clock::now()+std::chrono::seconds(8);
                    Channel channel;
                    server_handshake(server_fd.value,cfg,server_keys.pub,client_keys.pub,
                        [&](const auto& body){return sign(server_keys,body);
                        },channel,deadline);
                    Bytes request;
                    const bool read=channel.receive(server_fd.value,20,request,deadline);
                    if(attempt==0)require(read && request==payload && channel.send(server_fd.value,21,Bytes{7},deadline),"encrypted RPC round trip failed");
                    else require(!read,"old-session record accepted after fresh hybrid exchange");
                    passed=true;
                }catch(...){::shutdown(server_fd.value,SHUT_RDWR);
                }
            });
            try{
                const auto deadline=Clock::now()+std::chrono::seconds(8);
                Channel channel;
                client_handshake(client_fd.value,cfg,client_keys,server_keys.pub,channel,deadline);
                if(attempt==0){
                    first_binding=channel.binding();
                    require(channel.seal(20,payload,captured) && send_frame(client_fd.value,20,captured,deadline),"test request send failed");
                    Bytes response;
                    require(channel.receive(client_fd.value,21,response,deadline) && response==Bytes{7},"test response failed");
                }else{
                    require(channel.binding()!=first_binding && send_frame(client_fd.value,20,captured,deadline),"fresh handshake binding or replay injection failed");
                }
                server.join();
                require(passed,"hybrid authenticated exchange failed");
            }catch(...){::shutdown(client_fd.value,SHUT_RDWR);
            if(server.joinable())server.join();
            throw;
            }
        }
        std::cout<<"PASS: X25519 + ML-KEM, hybrid peer proofs, directional key confirmation and old-session rejection\n";
        const auto cfg=configuration("client");
        const auto c=nonce(),s=nonce();
        const auto base=transcript(cfg,c,s,server_keys.pub,client_keys.pub),proof=sign(server_keys,proof_body(base,1));
        require(!verify(server_keys.pub,proof_body(base,2),proof),"cross-phase proof accepted");
        require(!verify(server_keys.pub,proof_body(transcript(configuration("destination"),c,s,server_keys.pub,client_keys.pub),1),proof),"cross-role proof accepted");
        auto damaged=proof;
        damaged[64]^=1;
        require(!verify(server_keys.pub,proof_body(base,1),damaged),"single-signature fallback accepted");
        std::cout<<"PASS: protocol phase/role binding and mandatory ML-DSA proof\nREMOTE ENCRYPTED CONTROL CHANNEL TEST PASS\n";
        return 0;
    }catch(const std::exception& e){std::cerr<<"FAIL: "<<e.what()<<'\n';
    return 1;
    }
}
