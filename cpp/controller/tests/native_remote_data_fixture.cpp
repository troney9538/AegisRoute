#include <aegis/control/native_remote_channel.hpp>
#include <aegis/control/native_route_trust_files.hpp>
#include <aegis/control/signed_relay_inventory_v1.hpp>
#include <aegis/control/relay_inventory_frame_v1.hpp>
#include <aegis/control/health_report_message_v3.hpp>
#include <aegis/persistence/sqlite_reporter_authorization_v2.hpp>
#include <aegis/persistence/sqlite_trusted_reporter_store_v3.hpp>
#include <sqlite3.h>
#include <fstream>
#include <thread>

using namespace aegis;
namespace {
volatile std::sig_atomic_t running=1;
void stop(int){running=0;}
struct Identity {
    crypto::Ed25519KeyPair ed;
    crypto::MlDsa65KeyPair pq;
    Identity(){control::remote::require(crypto::ed25519_generate_key_pair(ed) && crypto::ml_dsa_65_generate_key_pair(pq),"fixture key generation failed");}
    ~Identity(){OPENSSL_cleanse(ed.private_key.data(),ed.private_key.size());}
    crypto::HybridPublicKeys pub() const{return {ed.public_key,pq.public_key};}
};
void save(const std::filesystem::path& path,const std::vector<std::uint8_t>& bytes){
    const auto temporary=path.string()+".new";
    std::ofstream out(temporary,std::ios::binary|std::ios::trunc);
    out.write(reinterpret_cast<const char*>(bytes.data()),bytes.size());
    out.close();
    control::remote::require(!out.fail(),"fixture write failed");
    std::filesystem::rename(temporary,path);
}
void public_key(const std::filesystem::path& path,const crypto::HybridPublicKeys& key){
    std::vector<std::uint8_t> bytes(key.ed25519.begin(),key.ed25519.end());
    bytes.insert(bytes.end(),key.ml_dsa_65.begin(),key.ml_dsa_65.end());
    save(path,bytes);
}
std::vector<std::uint8_t> frame(const std::vector<std::uint8_t>& body,const Identity& key){
    crypto::HybridSignature signature;
    control::RelayInventoryLengthV1 length;
    control::remote::require(control::encode_relay_inventory_length_v1(body.size(),length) &&
        crypto::hybrid_sign(key.ed.private_key,key.pq.private_key,body,signature),"fixture signing failed");
    std::vector<std::uint8_t> bytes(length.begin(),length.end());
    bytes.insert(bytes.end(),signature.ed25519.begin(),signature.ed25519.end());
    bytes.insert(bytes.end(),signature.ml_dsa_65.begin(),signature.ml_dsa_65.end());
    bytes.insert(bytes.end(),body.begin(),body.end());
    return bytes;
}
std::uint64_t milliseconds(){return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();}
}
int main(int argc,char** argv){
    try{
        using control::remote::require;
        require(argc==2 && ::geteuid()==10001,"fixture requires service UID 10001");
        ::umask(0077);
        std::signal(SIGTERM,stop);
        std::signal(SIGINT,stop);
        const std::filesystem::path state=argv[1];
        require(state.is_absolute() && std::filesystem::canonical(state)==state,"invalid fixture state");
        Identity reporter,authority;
        const auto exit_keys=control::remote::peer_pin(control::remote::configuration("destination"));
        const auto peer=control::remote::peer_pin(control::remote::configuration("client"));
        const auto allocation=control::remote::public_pin("/etc/aegisroute/native-issuers/allocation.pub");
        const auto grant=control::remote::public_pin("/etc/aegisroute/native-issuers/grant.pub");
        public_key(state/"directory.pub",reporter.pub());
        public_key(state/"authority.pub",authority.pub());
        control::RelayInventorySnapshot inventory;
        inventory.generation=1;
        for(unsigned i=0;i<4;++i){
            control::RelayRecord relay;
            relay.relay_id=std::array<std::string,4>{"A1-STAGED","B1-STAGED","C1","D1"}[i];
            relay.instance_id="native-"+relay.relay_id+"-v1";
            relay.domain=static_cast<control::RelayDomain>('A'+i);
            relay.state=control::RelayAdministrativeState::enabled;
            relay.ipv4_address="127.99.0."+std::to_string(11+i);
            inventory.relays.push_back(relay);
        }
        std::vector<std::uint8_t> body;
        require(control::encode_relay_inventory_v1(inventory,body),"fixture inventory encoding failed");
        save(state/"inventory.frame",frame(body,reporter));
        for(const auto* name:{"health.db","policy-health.db"}){
            sqlite3* raw=nullptr;
            require(sqlite3_open_v2((state/name).c_str(),&raw,SQLITE_OPEN_READWRITE|SQLITE_OPEN_NOFOLLOW,nullptr)==SQLITE_OK,"fixture database open failed");
            std::unique_ptr<sqlite3,decltype(&sqlite3_close)> database(raw,sqlite3_close);
            persistence::SqliteReporterAuthorizationV2 authorization(raw);
            persistence::SqliteTrustedReporterStoreV3 registry(raw);
            persistence::TrustedReporterCredentialV3 credential;
            credential.reporter_id="fixture-reporter";
            credential.version=1;
            credential.not_before_ms=milliseconds()-60000;
            credential.not_after_ms=milliseconds()+3600000;
            credential.public_keys=reporter.pub();
            for(const auto& relay:inventory.relays){
                credential.authorized_relays.insert(relay.relay_id);
                require(authorization.authorize(credential.reporter_id,relay.relay_id)==persistence::AuthorizationResult::applied,"fixture reporter authorization failed");
            }
            require(authorization.issue_epoch(credential.reporter_id,"fixture-epoch",credential.not_before_ms)==persistence::AuthorizationResult::applied &&
                registry.install(credential)==persistence::TrustedReporterStoreResultV3::applied,"fixture reporter enrollment failed");
        }
        const auto deadline=std::chrono::steady_clock::now()+std::chrono::minutes(30);
        std::uint64_t sequence=0,round=0;
        while(running && std::chrono::steady_clock::now()<deadline){
            ++round;
            const auto now=control::native_credential_time();
            for(unsigned i=0;i<4;++i){
                const auto& relay=inventory.relays[i];
                control::SignedHealthReportFieldsV3 health;
                health.health.reporter_id="fixture-reporter";
                health.health.reporting_epoch="fixture-epoch";
                health.health.sequence_number=++sequence;
                health.health.generated_at_unix_ms=milliseconds();
                health.health.report.relay_id=relay.relay_id;
                health.health.report.status=control::RelayHealthStatus::healthy;
                health.health.report.round_trip_time=std::chrono::milliseconds(10);
                health.relay_instance_id=relay.instance_id;
                require(control::encode_health_report_message_v3(health,body),"fixture health encoding failed");
                save(state/("health-"+std::to_string(i)+".frame"),frame(body,reporter));
                control::SignedNativeTrustSnapshot snapshot;
                snapshot.sequence=round;
                snapshot.issued_at=now;
                snapshot.expires_at=now+45;
                snapshot.trust={"aegis-native-issuer-v1",relay.relay_id,relay.instance_id,1,allocation,grant};
                control::NativeInitiatorCredential owner{"aegisroute-client",peer,1,now+45,false,true};
                snapshot.credentials.emplace(owner.identity,owner);
                for(const auto role:{control::NativeBoundary::edge,control::NativeBoundary::exit}){
                    control::NativeBoundaryCredential boundary;
                    boundary.boundary=role;
                    boundary.identity=role==control::NativeBoundary::edge?"aegisroute-client":"aegisroute-destination";
                    boundary.instance_id=role==control::NativeBoundary::edge?"native-edge-v1":"native-exit-v1";
                    boundary.address=role==control::NativeBoundary::edge?"10.51.0.10":"10.52.0.10";
                    boundary.port=17444;
                    boundary.inventory_generation=1;
                    boundary.expires_at=now+45;
                    boundary.revoked=false;
                    boundary.identity_keys=role==control::NativeBoundary::edge?peer:exit_keys;
                    snapshot.boundaries.emplace(role,boundary);
                }
                require(control::sign_native_trust_snapshot(snapshot,authority.ed.private_key,authority.pq.private_key) &&
                    control::encode_native_trust_wire(snapshot,body),"fixture Trust encoding failed");
                save(state/("trust-"+std::to_string(i)),body);
            }
            const auto marker=std::to_string(round);
            save(state/"round",{marker.begin(),marker.end()});
            for(unsigned tick=0;tick<20 && running;++tick)std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
        return 0;
    }catch(const std::exception& error){std::cerr<<error.what()<<'\n';return 1;}
}
