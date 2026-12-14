#pragma once
#include "native_issuer_keys.hpp"
#include "native_route_inputs.hpp"
#include <aegis/control/native_controller_sessions.hpp>
#include <optional>

namespace aegis::controller {
inline constexpr char native_issuer_replay_schema[]=R"SQL(
CREATE TABLE native_issuer_trust_replay (
 relay_id TEXT PRIMARY KEY NOT NULL CHECK(length(relay_id)>0),
 sequence BLOB NOT NULL CHECK(typeof(sequence)='blob' AND length(sequence)=8)
) WITHOUT ROWID;
)SQL";
class NativeCredentialIssuer final {
public:
    NativeCredentialIssuer(control::ControllerCircuitLifecycle& lifecycle,NativeRouteInputs& inputs,
            const control::ControllerPolicyClient& policy,control::NativeControllerSessions& sessions,
            std::function<bool(const control::NativeCredentialIpcSession&)> client_current)
        : lifecycle_(lifecycle),inputs_(inputs),policy_(policy),sessions_(sessions),client_current_(std::move(client_current)) {}
    [[nodiscard]] bool initialize(const std::filesystem::path& issuer_config,
            const std::filesystem::path& authority_pin,const std::filesystem::path& snapshots,
            const std::filesystem::path& replay_database) {
        try {
            if(!keys_.initialize(issuer_config) || !control::read_native_authority_pin(authority_pin,authority_) ||
                !replay_database.is_absolute() || std::filesystem::canonical(replay_database)!=replay_database ||
                !snapshots.is_absolute() || std::filesystem::canonical(snapshots)!=snapshots)return false;
            struct stat file{},parent{};
            if(::lstat(replay_database.c_str(),&file)!=0 || !S_ISREG(file.st_mode) || file.st_uid!=10001 ||
                file.st_nlink!=1 || (file.st_mode&07777)!=0600 || ::lstat(replay_database.parent_path().c_str(),&parent)!=0 ||
                !S_ISDIR(parent.st_mode) || parent.st_uid!=10001 || (parent.st_mode&07777)!=0700)return false;
            sqlite3* db{};const auto opened=sqlite3_open_v2(replay_database.c_str(),&db,SQLITE_OPEN_READWRITE|SQLITE_OPEN_NOFOLLOW,nullptr);
            replay_.reset(db);
            if(opened!=SQLITE_OK || sqlite3_busy_timeout(db,3000)!=SQLITE_OK ||
                sqlite3_exec(db,"PRAGMA synchronous=FULL;",nullptr,nullptr,nullptr)!=SQLITE_OK)return false;
            sqlite3_stmt* statement{};
            if(sqlite3_prepare_v2(db,"SELECT relay_id,sequence FROM native_issuer_trust_replay LIMIT 0",-1,&statement,nullptr)!=SQLITE_OK)return false;
            const bool valid=sqlite3_step(statement)==SQLITE_DONE;sqlite3_finalize(statement);
            if(!valid)return false;
            if(sqlite3_prepare_v2(db,"SELECT count(*) FROM native_issuer_trust_replay WHERE "
                "typeof(relay_id)!='text' OR length(relay_id)=0 OR typeof(sequence)!='blob' OR length(sequence)!=8",
                -1,&statement,nullptr)!=SQLITE_OK)return false;
            const bool rows_valid=sqlite3_step(statement)==SQLITE_ROW && sqlite3_column_int64(statement,0)==0;
            sqlite3_finalize(statement);if(!rows_valid)return false;
            authority_pin_=authority_pin;snapshots_=snapshots;return true;
        }catch(...){return false;}
    }
    [[nodiscard]] bool enroll(const control::NativeCredentialIpcSession& owner,std::uint64_t expires) {
        const auto direction = owner.direction == control::ExtensionGrantDirection::outbound
            ? control::CircuitDirection::forward : control::CircuitDirection::return_path;
        if (const auto allocation = lifecycle_.native_allocation(owner.session_id, direction);
            allocation && allocation->reserve_approval) {
            return false;
        }
        const auto now=control::native_credential_time();
        for(auto i=enrolled_.begin();i!=enrolled_.end();) {
            if(i->second<=now)i=enrolled_.erase(i);else ++i;
        }
        const auto key=std::make_pair(owner.session_id,owner.direction);
        if(enrolled_.contains(key))return true;
        if(!revalidate_authenticated(owner,expires))return false;
        if(!sessions_.enroll(owner,expires,[this,owner,expires]{return revalidate_authenticated(owner,expires);},
            [this,owner,expires](const auto& nonce,control::NativeCredentialSet& output){
                return issue_authenticated(owner,expires,nonce,output,nullptr);
            }))return false;
        enrolled_[key]=expires;return true;
    }
    [[nodiscard]] bool revalidate_authenticated(
            const control::NativeCredentialIpcSession& owner, std::uint64_t expires) {
        return resolve(owner, expires).has_value();
    }
    // Internal service boundary only. Remote callers must already have a
    // confirmed encrypted channel and a pinned, currently authorized identity.
    [[nodiscard]] bool issue_authenticated(const control::NativeCredentialIpcSession& owner,std::uint64_t expires,
            const std::array<std::uint8_t,32>& nonce,control::NativeCredentialSet& output,
            control::NativeRouteTrustFiles* released_trust,
            std::optional<std::uint64_t> signing_deadline = std::nullopt){
        const auto trust=resolve(owner,expires);if(!trust)return false;
        control::NativeCredentialSet set;
        const auto direction=owner.direction==control::ExtensionGrantDirection::outbound?
            control::CircuitDirection::forward:control::CircuitDirection::return_path;
        const auto allocation = lifecycle_.native_allocation(owner.session_id, direction);
        if (!allocation) return false;
        if (signing_deadline || allocation->reserve_approval) {
            signing_deadline = std::min({signing_deadline.value_or(expires), expires, trust->expires_at});
            if (allocation->reserve_approval) {
                signing_deadline = std::min(*signing_deadline, allocation->reserve_approval->expires_at);
            }
        }
        if(!control::issue_owned_native_credentials(lifecycle_,owner.session_id,direction,inputs_.evaluation(),policy_,
            trust->relays,trust->terminal,owner.initiator_id,owner.initiator_keys,false,
            keys_.allocation_ed,keys_.allocation_pq,keys_.grant_ed,keys_.grant_pq,set,signing_deadline))return false;
        const auto final_trust=resolve(owner,expires);
        if (!final_trust || (signing_deadline && final_trust->expires_at < *signing_deadline)) return false;
        set.expires_at=std::min({set.expires_at,expires,trust->expires_at,final_trust->expires_at});set.delivery_nonce=nonce;
        if(set.expires_at<=control::native_credential_time() ||
            !control::sign_native_credential_set(set,keys_.allocation_ed,keys_.allocation_pq) ||
            !control::verify_native_credential_set(set,owner.session_id,owner.initiator_id,owner.initiator_keys,
                owner.direction,final_trust->relays,final_trust->terminal,control::native_credential_time()))return false;
        output=std::move(set);if(released_trust)*released_trust=*final_trust;return true;
    }
    [[nodiscard]] crypto::HybridPublicKeys server_public_keys() const{return keys_.allocation_public;}
    [[nodiscard]] std::vector<std::uint8_t> sign_remote_handshake(const std::vector<std::uint8_t>& bytes) const{
        constexpr std::string_view domain="AegisRoute/RemoteControl/v1";
        if(bytes.size()<domain.size()+1 || !std::equal(domain.begin(),domain.end(),bytes.begin()) || bytes[domain.size()]!=0 || !keys_.current())return {};
        crypto::HybridSignature signature{};
        if(!crypto::hybrid_sign(keys_.allocation_ed,keys_.allocation_pq,bytes,signature))return {};
        std::vector<std::uint8_t> result(signature.ed25519.begin(),signature.ed25519.end());
        result.insert(result.end(),signature.ml_dsa_65.begin(),signature.ml_dsa_65.end());return result;
    }
private:
    bool observe(const control::SignedNativeTrustSnapshot& snapshot,const std::vector<std::uint8_t>& wire) {
        if(storage_failed_)return false;
        const auto it=installed_.find(snapshot.trust.relay_id);
        if(it!=installed_.end() && it->second==wire)return true;
        sqlite3_stmt* statement{};
        constexpr auto sql="INSERT INTO native_issuer_trust_replay(relay_id,sequence) VALUES(?1,?2) "
            "ON CONFLICT(relay_id) DO UPDATE SET sequence=excluded.sequence WHERE excluded.sequence>native_issuer_trust_replay.sequence";
        if(sqlite3_prepare_v2(replay_.get(),sql,-1,&statement,nullptr)!=SQLITE_OK){storage_failed_=true;return false;}
        std::array<std::uint8_t,8> sequence{};
        for(unsigned i=0;i<8;++i)sequence[7-i]=static_cast<std::uint8_t>(snapshot.sequence>>(8*i));
        const bool executed=sqlite3_bind_text(statement,1,snapshot.trust.relay_id.c_str(),-1,SQLITE_TRANSIENT)==SQLITE_OK &&
            sqlite3_bind_blob(statement,2,sequence.data(),sequence.size(),SQLITE_TRANSIENT)==SQLITE_OK &&
            sqlite3_step(statement)==SQLITE_DONE;
        const bool updated=executed && sqlite3_changes(replay_.get())==1;
        if(sqlite3_finalize(statement)!=SQLITE_OK || !executed)storage_failed_=true;
        if(storage_failed_)return false;
        if(updated)installed_[snapshot.trust.relay_id]=wire;
        return updated;
    }
    std::optional<control::NativeRouteTrustFiles> resolve(const control::NativeCredentialIpcSession& owner,std::uint64_t expires) {
        using namespace control;
        crypto::HybridPublicKeys current{};
        const auto now = native_credential_time();
        if(storage_failed_ || now==0 || expires<=now ||
            (owner.direction!=ExtensionGrantDirection::outbound && owner.direction!=ExtensionGrantDirection::return_path) ||
            !client_current_(owner) || !inputs_.current() || !keys_.current() ||
            !read_native_authority_pin(authority_pin_,current) || !same_native_credential_keys(current,authority_))return std::nullopt;
        const auto direction=owner.direction==ExtensionGrantDirection::outbound?CircuitDirection::forward:CircuitDirection::return_path;
        const auto allocation=lifecycle_.native_allocation(owner.session_id,direction);
        if(!allocation || allocation->selection.inventory_generation!=inputs_.evaluation().inventory_generation() ||
            (allocation->reserve_approval && owner.authorized_uid!=static_cast<uid_t>(-1)) ||
            !allocation->policy_approved(policy_,now) ||
            !inputs_.evaluation().evaluate(allocation->selection.route,std::chrono::steady_clock::now(),
                std::chrono::seconds(30),allocation->operating_mode()).approved())return std::nullopt;
        auto result=read_native_route_trust_files(snapshots_,authority_,allocation->selection.route.relay_ids,
            allocation->selection.inventory_generation,owner.initiator_id,owner.initiator_keys,owner.direction,false,
            [this](const auto& snapshot,const auto& wire){return observe(snapshot,wire);});
        if(!result)return std::nullopt;
        for(const auto& trust:result->relays) {
            const auto* relay=inputs_.evaluation().directory().find(trust.relay_id);
            if(!relay || relay->instance_id!=trust.relay_instance_id || trust.issuer_key_id!=keys_.issuer_id ||
                !same_native_credential_keys(trust.allocation_issuer_keys,keys_.allocation_public) ||
                !same_native_credential_keys(trust.grant_issuer_keys,keys_.grant_public))return std::nullopt;
        }
        return result;
    }
    control::ControllerCircuitLifecycle& lifecycle_;
    NativeRouteInputs& inputs_;
    const control::ControllerPolicyClient& policy_;
    control::NativeControllerSessions& sessions_;
    std::function<bool(const control::NativeCredentialIpcSession&)> client_current_;
    NativeIssuerKeys keys_;
    crypto::HybridPublicKeys authority_{};
    std::filesystem::path authority_pin_,snapshots_;
    std::unique_ptr<sqlite3,decltype(&sqlite3_close)> replay_{nullptr,sqlite3_close};
    std::map<std::string,std::vector<std::uint8_t>> installed_;
    std::map<std::pair<std::string,control::ExtensionGrantDirection>,std::uint64_t> enrolled_;
    bool storage_failed_{false};
};
} // namespace aegis::controller
