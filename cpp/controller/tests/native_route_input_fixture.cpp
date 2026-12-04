#include <aegis/control/signed_relay_inventory_v1.hpp>
#include <aegis/control/relay_inventory_frame_v1.hpp>
#include <aegis/control/health_report_message_v3.hpp>
#include <aegis/persistence/sqlite_reporter_authorization_v2.hpp>
#include <aegis/persistence/sqlite_trusted_reporter_store_v3.hpp>
#include <sqlite3.h>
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
        crypto::Ed25519KeyPair ed{}; crypto::MlDsa65KeyPair ml{};
        require(crypto::ed25519_generate_key_pair(ed) && crypto::ml_dsa_65_generate_key_pair(ml));
        std::vector<std::uint8_t> pub;
        append(pub,ed.public_key); append(pub,ml.public_key); write(dir/"directory.pub",pub);
        control::RelayInventorySnapshot inventory{}; inventory.generation=1;
        for (int i=0;i<4;++i) {
            control::RelayRecord relay{};
            relay.relay_id="relay-"+std::to_string(i);
            relay.instance_id="instance-"+std::to_string(i);
            relay.domain=static_cast<control::RelayDomain>('A'+i);
            relay.state=control::RelayAdministrativeState::enabled;
            relay.ipv4_address="10.99."+std::to_string(i)+".2";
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
        std::cout << "Synthetic signed inputs prepared; no private keys written\n";
        return 0;
    } catch (const std::exception& e) { std::cerr<<e.what()<<'\n'; return 1; }
}
