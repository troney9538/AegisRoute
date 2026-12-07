#include <aegis/control/native_route_trust_files.hpp>
#include <openssl/crypto.h>
#include <fstream>
#include <iostream>
#include <stdexcept>

using namespace aegis;
namespace {
void require(bool result){if(!result)throw std::runtime_error("signed Trust fixture operation failed");}
void save(const std::filesystem::path& path,const std::vector<std::uint8_t>& bytes){
    require(!std::filesystem::exists(path));std::ofstream out(path,std::ios::binary);
    out.write(reinterpret_cast<const char*>(bytes.data()),bytes.size());out.close();require(!out.fail());
}
}
int main(int argc,char** argv){
    try {
        require(argc==2 && ::geteuid()==10001);
        const std::filesystem::path directory=argv[1];
        require(directory.is_absolute() && std::filesystem::canonical(directory)==directory);
        const auto client=control::load_native_client_pin("/etc/aegisroute/native-clients/aegis-client.conf");require(client.has_value());
        crypto::HybridPublicKeys allocation{},grant{};
        require(control::read_native_authority_pin("/etc/aegisroute/native-issuers/allocation.pub",allocation) &&
            control::read_native_authority_pin("/etc/aegisroute/native-issuers/grant.pub",grant));
        crypto::Ed25519KeyPair authority_ed{},edge_ed{},exit_ed{};
        crypto::MlDsa65KeyPair authority_pq{},edge_pq{},exit_pq{};
        require(crypto::ed25519_generate_key_pair(authority_ed) && crypto::ml_dsa_65_generate_key_pair(authority_pq) &&
            crypto::ed25519_generate_key_pair(edge_ed) && crypto::ml_dsa_65_generate_key_pair(edge_pq) &&
            crypto::ed25519_generate_key_pair(exit_ed) && crypto::ml_dsa_65_generate_key_pair(exit_pq));
        std::vector<std::uint8_t> public_bytes(authority_ed.public_key.begin(),authority_ed.public_key.end());
        public_bytes.insert(public_bytes.end(),authority_pq.public_key.begin(),authority_pq.public_key.end());save(directory/"authority.pub",public_bytes);
        const auto now=control::native_credential_time();
        for(unsigned sequence=1;sequence<=4;++sequence){
            for(unsigned i=0;i<4;++i){
                control::SignedNativeTrustSnapshot snapshot;
                snapshot.sequence=sequence;snapshot.issued_at=now;snapshot.expires_at=now+60;
                snapshot.trust={"aegis-native-issuer-v1","relay-"+std::to_string(i),"instance-"+std::to_string(i),1,allocation,grant};
                control::NativeInitiatorCredential owner{client->initiator_id,client->keys,1,now+60,sequence==2,true};
                snapshot.credentials.emplace(owner.identity,owner);
                for(auto role:{control::NativeBoundary::edge,control::NativeBoundary::exit}){
                    control::NativeBoundaryCredential boundary;
                    boundary.boundary=role;boundary.identity=role==control::NativeBoundary::edge?"fixture-edge":"fixture-exit";
                    boundary.instance_id=boundary.identity+"-instance";boundary.address="127.0.0.1";boundary.port=7443;
                    boundary.inventory_generation=1;boundary.expires_at=now+60;boundary.revoked=false;
                    boundary.alternate_address="::1";boundary.alternate_port=7443;
                    boundary.identity_keys=role==control::NativeBoundary::edge?
                        crypto::HybridPublicKeys{edge_ed.public_key,edge_pq.public_key}:crypto::HybridPublicKeys{exit_ed.public_key,exit_pq.public_key};
                    snapshot.boundaries.emplace(role,boundary);
                }
                std::vector<std::uint8_t> wire;
                require(control::sign_native_trust_snapshot(snapshot,authority_ed.private_key,authority_pq.private_key) &&
                    control::encode_native_trust_wire(snapshot,wire));
                save(directory/("trust-"+std::to_string(sequence)+"-relay-"+std::to_string(i)),wire);
            }
        }
        OPENSSL_cleanse(authority_ed.private_key.data(),authority_ed.private_key.size());
        OPENSSL_cleanse(edge_ed.private_key.data(),edge_ed.private_key.size());
        OPENSSL_cleanse(exit_ed.private_key.data(),exit_ed.private_key.size());
        std::cout<<"Synthetic signed Trust snapshots prepared; no private signing keys written\n";return 0;
    }catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
}
