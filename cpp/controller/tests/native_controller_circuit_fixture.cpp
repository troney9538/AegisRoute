#include <aegis/control/signed_relay_inventory_v1.hpp>
#include <aegis/control/relay_inventory_frame_v1.hpp>
#include <aegis/control/health_report_message_v3.hpp>
#include <aegis/persistence/sqlite_reporter_authorization_v2.hpp>
#include <aegis/persistence/sqlite_trusted_reporter_store_v3.hpp>
#include <sqlite3.h>
#include <aegis/control/native_remote_channel.hpp>
#include <aegis/control/native_route_trust_files.hpp>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <chrono>
#include <stdexcept>
#include <unistd.h>

using namespace aegis;
namespace {
void require(bool ok) { if (!ok) throw std::runtime_error("fixture operation failed"); }
void write(const std::filesystem::path& p, const std::vector<std::uint8_t>& bytes) {
    require(!std::filesystem::exists(p));
    std::ofstream out(p, std::ios::binary);
    out.write(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    out.close(); require(!out.fail());
}
template<class T> void append(std::vector<std::uint8_t>& out, const T& bytes) {
    out.insert(out.end(), bytes.begin(), bytes.end());
}
std::vector<std::uint8_t> frame(const std::vector<std::uint8_t>& body,
        const crypto::Ed25519KeyPair& ed, const crypto::MlDsa65KeyPair& ml) {
    crypto::HybridSignature signature{};
    control::RelayInventoryLengthV1 length{};
    require(control::encode_relay_inventory_length_v1(body.size(), length));
    require(crypto::hybrid_sign(ed.private_key, ml.private_key, body, signature));
    std::vector<std::uint8_t> out;
    append(out,length); append(out,signature.ed25519); append(out,signature.ml_dsa_65); append(out,body);
    return out;
}
}
int main(int argc, char** argv) {
    try {
        require(argc == 2 && ::geteuid() == 10001);
        const std::filesystem::path dir{argv[1]};
        ::umask(0077);
        const char* configured=std::getenv("AEGIS_CONTROLLER_CIRCUIT_FIXTURE_CONFIG");
        require(configured!=nullptr);
        const auto config_bytes=control::remote::root_file(configured,16384);
        const std::string config_text(config_bytes.begin(),config_bytes.end());
        std::map<std::string,std::string> config;
        std::size_t offset=0;
        while(offset<config_text.size()){
            const auto end=config_text.find('\n',offset);
            const auto line=config_text.substr(offset,end==std::string::npos?config_text.size()-offset:end-offset);
            const auto equal=line.find('=');
            require(equal!=std::string::npos && config.emplace(line.substr(0,equal),line.substr(equal+1)).second);
            offset=end==std::string::npos?config_text.size():end+1;
        }
        require(config.size()==14);

        crypto::Ed25519KeyPair ed{}; crypto::MlDsa65KeyPair ml{};
        require(crypto::ed25519_generate_key_pair(ed) && crypto::ml_dsa_65_generate_key_pair(ml));
        std::vector<std::uint8_t> pub;
        append(pub,ed.public_key); append(pub,ml.public_key); write(dir/"directory.pub",pub);
        control::RelayInventorySnapshot inventory{}; inventory.generation=1;
        for (int i=0;i<4;++i) {
            control::RelayRecord relay{};
            relay.relay_id=config.at("relay."+std::to_string(i)+".id");
            relay.instance_id=config.at("relay."+std::to_string(i)+".instance");
            relay.domain=static_cast<control::RelayDomain>('A'+i);
            relay.state=control::RelayAdministrativeState::enabled;
            relay.ipv4_address=config.at("relay."+std::to_string(i)+".address");
            inventory.relays.push_back(relay);
        }
        std::vector<std::uint8_t> body;
        require(control::encode_relay_inventory_v1(inventory,body));
        auto signed_inventory=frame(body,ed,ml); write(dir/"inventory.frame",signed_inventory);
        signed_inventory.back()^=1; write(dir/"inventory-tampered.frame",signed_inventory);
        sqlite3* raw{};
        require(sqlite3_open_v2((dir/"health.db").c_str(),&raw,SQLITE_OPEN_READWRITE|SQLITE_OPEN_NOFOLLOW,nullptr)==SQLITE_OK);
        const std::unique_ptr<sqlite3,decltype(&sqlite3_close)> db(raw,sqlite3_close);
        persistence::SqliteReporterAuthorizationV2 authorization(raw);
        persistence::SqliteTrustedReporterStoreV3 registry(raw);
        const auto now=static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
        persistence::TrustedReporterCredentialV3 credential{};
        credential.reporter_id="fixture-reporter"; credential.version=1;
        credential.not_before_ms=now-60000; credential.not_after_ms=now+600000;
        credential.public_keys={ed.public_key,ml.public_key};
        for (const auto& relay:inventory.relays) {
            credential.authorized_relays.insert(relay.relay_id);
            require(authorization.authorize("fixture-reporter",relay.relay_id)==persistence::AuthorizationResult::applied);
        }
        require(authorization.issue_epoch("fixture-reporter","fixture-epoch",now-60000)==persistence::AuthorizationResult::applied);
        require(registry.install(credential)==persistence::TrustedReporterStoreResultV3::applied);
        std::uint64_t sequence=0;
        for (int round=0;round<2;++round) {
            for (int i=0;i<4;++i) {
                const auto& relay=inventory.relays[i];
                control::SignedHealthReportFieldsV3 fields{};
                fields.health.reporter_id="fixture-reporter"; fields.health.reporting_epoch="fixture-epoch";
                fields.health.sequence_number=++sequence; fields.health.generated_at_unix_ms=now;
                fields.health.report.relay_id=relay.relay_id;
                fields.health.report.status=control::RelayHealthStatus::healthy;
                fields.health.report.round_trip_time=std::chrono::milliseconds(10);
                fields.relay_instance_id=relay.instance_id;
                require(control::encode_health_report_message_v3(fields,body));
                write(dir/("health-"+std::to_string(round)+"-"+std::to_string(i)+".frame"),frame(body,ed,ml));
                if (round==0 && i==0) {
                    fields.health.generated_at_unix_ms=now-60000;
                    require(control::encode_health_report_message_v3(fields,body));
                    write(dir/"health-stale.frame",frame(body,ed,ml));
                    fields.health.generated_at_unix_ms=now;
                    fields.relay_instance_id="wrong-instance";
                    require(control::encode_health_report_message_v3(fields,body));
                    write(dir/"health-wrong-instance.frame",frame(body,ed,ml));
                }
            }
        }

        const auto owner=control::load_native_client_pin("/etc/aegisroute/native-clients/aegis-client.conf");
        require(owner.has_value());
        crypto::HybridPublicKeys allocation{},grant{};
        require(control::read_native_authority_pin("/etc/aegisroute/native-issuers/allocation.pub",allocation) &&
            control::read_native_authority_pin("/etc/aegisroute/native-issuers/grant.pub",grant));
        crypto::Ed25519KeyPair authority_ed{},edge_ed{},exit_ed{};
        crypto::MlDsa65KeyPair authority_pq{},edge_pq{},exit_pq{};
        require(crypto::ed25519_generate_key_pair(authority_ed) && crypto::ml_dsa_65_generate_key_pair(authority_pq) &&
            crypto::ed25519_generate_key_pair(edge_ed) && crypto::ml_dsa_65_generate_key_pair(edge_pq) &&
            crypto::ed25519_generate_key_pair(exit_ed) && crypto::ml_dsa_65_generate_key_pair(exit_pq));
        std::vector<std::uint8_t> authority_public;
        append(authority_public,authority_ed.public_key);append(authority_public,authority_pq.public_key);
        write(dir/"authority.pub",authority_public);
        const auto seconds=control::native_credential_time();
        for(const auto role:{control::NativeBoundary::edge,control::NativeBoundary::exit}){
            const bool is_edge=role==control::NativeBoundary::edge;
            const auto name=is_edge?"CONTROLLER-EDGE":"CONTROLLER-EXIT";
            const auto& signing=is_edge?edge_ed:exit_ed;
            const auto& pq_signing=is_edge?edge_pq:exit_pq;
            std::vector<std::uint8_t> private_bytes;
            append(private_bytes,signing.private_key);
            append(private_bytes,std::span<const std::uint8_t>{pq_signing.private_key.data(),pq_signing.private_key.size()});
            write(dir/(std::string(name)+".private"),private_bytes);
            OPENSSL_cleanse(private_bytes.data(),private_bytes.size());
        }
        for(const auto& relay:inventory.relays){
            control::SignedNativeTrustSnapshot snapshot;
            snapshot.sequence=1;snapshot.issued_at=seconds;snapshot.expires_at=seconds+60;
            snapshot.trust={"aegis-native-issuer-v1",relay.relay_id,relay.instance_id,1,allocation,grant};
            control::NativeInitiatorCredential credential{owner->initiator_id,owner->keys,1,seconds+60,false,true};
            snapshot.credentials.emplace(credential.identity,credential);
            for(const auto role:{control::NativeBoundary::edge,control::NativeBoundary::exit}){
                const bool is_edge=role==control::NativeBoundary::edge;
                control::NativeBoundaryCredential boundary;
                boundary.boundary=role;boundary.identity=is_edge?"CONTROLLER-EDGE":"CONTROLLER-EXIT";
                boundary.instance_id=boundary.identity+"-instance";
                boundary.address="127.0.0.1";boundary.port=static_cast<std::uint16_t>(std::stoul(config.at(is_edge?"edge_port":"exit_port")));
                boundary.inventory_generation=1;boundary.expires_at=seconds+60;boundary.revoked=false;
                boundary.identity_keys=is_edge?crypto::HybridPublicKeys{edge_ed.public_key,edge_pq.public_key}:crypto::HybridPublicKeys{exit_ed.public_key,exit_pq.public_key};
                snapshot.boundaries.emplace(role,boundary);
            }
            std::vector<std::uint8_t> wire;
            require(control::sign_native_trust_snapshot(snapshot,authority_ed.private_key,authority_pq.private_key) && control::encode_native_trust_wire(snapshot,wire));
            write(dir/("trust-1-"+relay.relay_id),wire);
        }
        for(auto* key:{&ed,&authority_ed,&edge_ed,&exit_ed})OPENSSL_cleanse(key->private_key.data(),key->private_key.size());
        std::cout<<"ISOLATED CONTROLLER CIRCUIT INPUTS PREPARED; PERMANENT PRIVATE KEYS NOT COPIED\n";

        return 0;
    } catch (const std::exception& e) { std::cerr<<e.what()<<'\n'; return 1; }
}
