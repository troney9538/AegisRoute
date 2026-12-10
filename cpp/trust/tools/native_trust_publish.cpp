#include "../src/native_publication_sequence.hpp"
#include <aegis/control/native_trust_publisher.hpp>
#include <aegis/control/native_route_trust_files.hpp>
#include <charconv>
#include <fstream>
#include <set>
#include <thread>

using namespace aegis;
namespace {
using control::remote::Bytes;
using control::remote::require;
constexpr std::uint64_t primary_relay_count = 12;
constexpr std::uint64_t max_reserve_relay_count = 6;
volatile std::sig_atomic_t running=1;
void stop(int){running=0;}
std::map<std::string,std::string> fields(const Bytes& bytes){
    const std::string text(bytes.begin(),bytes.end());
    require(text.find('\0')==std::string::npos,"invalid policy bytes");
    std::map<std::string,std::string> result;
    std::size_t offset=0;
    while(offset<text.size()){
        const auto end=text.find('\n',offset);
        const auto line=text.substr(offset,end==std::string::npos?text.size()-offset:end-offset);
        const auto equal=line.find('=');
        require(equal!=std::string::npos && equal>0 && equal+1<line.size() && result.emplace(line.substr(0,equal),line.substr(equal+1)).second,"invalid or duplicate policy field");
        offset=end==std::string::npos?text.size():end+1;
    }
    return result;
}
std::uint64_t number(const std::string& text){
    std::uint64_t value=0;
    const auto result=std::from_chars(text.data(),text.data()+text.size(),value);
    require(result.ec==std::errc{} && result.ptr==text.data()+text.size(),"invalid policy number");
    return value;
}
class Policy final {
public:
    explicit Policy(const std::filesystem::path& path){
        values=fields(capture(path,65536));
        require(values.at("version")=="1","unsupported publication policy");
        std::set<std::string> expected={"version","generation","issuer_key_id","authority_config","allocation_pin","grant_pin",
            "client_id","client_pin","authorization_database","relay_count"};
        for(const auto* prefix:{"edge","exit"})for(const auto* suffix:{"id","instance","address","port","pin"})expected.insert(std::string(prefix)+"_"+suffix);
        if (values.contains("http_return")) {
            require(values.at("http_return") == "1", "invalid HTTP return policy");
            expected.insert("http_return");
        }
        const auto count = number(values.at("relay_count"));
        std::uint64_t reserve_count = 0;
        if (const auto reserve = values.find("reserve_relay_count"); reserve != values.end()) {
            reserve_count = number(reserve->second);
            require(reserve_count <= max_reserve_relay_count, "invalid reserve relay count");
            expected.insert(reserve->first);
        }
        require(count == primary_relay_count + reserve_count,
                "relay count must match twelve primary relays plus configured reserve relays");
        for(unsigned i=0;i<count;++i)for(const auto* suffix:{"id","instance","pin"})expected.insert("relay."+std::to_string(i)+"."+suffix);
        std::set<std::string> supplied;
        for(const auto& [key,value]:values){(void)value;supplied.insert(key);}
        require(supplied==expected,"unknown or missing publication fields");
        generation=number(values.at("generation"));
        require(generation>0 && control::native_credential_identifier(values.at("issuer_key_id")) &&
            control::native_credential_identifier(values.at("client_id")),"invalid publication identity/generation");
        authority_config=fields(capture(values.at("authority_config"),4096));
        require(authority_config.size()==4 && authority_config.at("version")=="1" &&
            authority_config.at("authority_id")=="aegis-native-trust-v1","invalid authority configuration");
        authority=pin(authority_config.at("public_key_file"));
        allocation=pin(values.at("allocation_pin"));
        grant=pin(values.at("grant_pin"));
        client=pin(values.at("client_pin"));
        require(!control::remote::same(authority,allocation) && !control::remote::same(authority,grant) &&
            !control::remote::same(allocation,grant),"authority and issuer keys must differ");
        std::set<std::string> ids;
        std::set<control::remote::Nonce> fingerprints;
        for(unsigned i=0;i<count;++i){
            const auto prefix="relay."+std::to_string(i)+".";
            const auto& id=values.at(prefix+"id");
            require(control::native_credential_identifier(id) && control::native_credential_identifier(values.at(prefix+"instance")) && ids.insert(id).second &&
                fingerprints.insert(control::remote::digest(pin(values.at(prefix+"pin")))).second,"invalid/duplicate relay identity");
            relays.emplace_back(id,values.at(prefix+"instance"));
        }
        for(const auto role:{control::NativeBoundary::edge,control::NativeBoundary::exit}){
            const std::string prefix=role==control::NativeBoundary::edge?"edge":"exit";
            control::NativeBoundaryCredential boundary;
            boundary.boundary=role;
            boundary.identity=values.at(prefix+"_id");
            boundary.instance_id=values.at(prefix+"_instance");
            boundary.address=values.at(prefix+"_address");
            const auto port=number(values.at(prefix+"_port"));
            require(port>0 && port<=65535,"invalid boundary port");
            boundary.port=static_cast<std::uint16_t>(port);
            boundary.inventory_generation=generation;
            boundary.revoked=true;
            boundary.identity_keys=pin(values.at(prefix+"_pin"));
            boundaries.emplace(role,boundary);
        }
    }
    bool current() const{
        try{
            for(const auto& [path,bytes]:captured)if(control::remote::root_file(path,65536)!=bytes)return false;
            return true;
        }catch(...){return false;}
    }
    control::SignedNativeTrustSnapshot snapshot(const std::string& id,const std::string& instance,std::uint64_t sequence,std::uint64_t now,const trust::NativeAuthorizations& authorizations) const{
        control::SignedNativeTrustSnapshot result;
        result.sequence=sequence;result.issued_at=now;result.expires_at=now+45;
        result.trust={values.at("issuer_key_id"),id,instance,generation,allocation,grant};
        const bool allowed=authorizations.at("client").permits(now);
        control::NativeInitiatorCredential owner{values.at("client_id"),client,generation,allowed?std::min(now+45,authorizations.at("client").expires_at):now+45,!allowed,allowed};
        result.credentials.emplace(owner.identity,owner);
        if (values.contains("http_return")) {
            const auto& destination = boundaries.at(control::NativeBoundary::exit);
            const auto& state = authorizations.at("http_return");
            const bool permitted = state.permits(now);
            control::NativeInitiatorCredential return_owner{
                destination.identity, destination.identity_keys, generation,
                permitted ? std::min(now + 45, state.expires_at) : now + 45,
                !permitted, permitted};
            require(result.credentials.emplace(return_owner.identity, return_owner).second,
                    "HTTP return identity duplicates client identity");
        }
        result.boundaries=boundaries;
        for(auto& [role,boundary]:result.boundaries){
            const auto& state=authorizations.at(role==control::NativeBoundary::edge?"edge":"exit");
            boundary.revoked=!state.permits(now);
            boundary.expires_at=boundary.revoked?now+45:std::min(now+45,state.expires_at);
        }
        return result;
    }
    trust::NativeAuthorizations expected_authorizations() const{
        trust::NativeAuthorizations result;
        result["client"]={values.at("client_id"),control::remote::digest(client),1,0,false};
        for(const auto& [role,boundary]:boundaries)
            result[role==control::NativeBoundary::edge?"edge":"exit"]={boundary.identity,control::remote::digest(boundary.identity_keys),1,0,false};
        if (values.contains("http_return")) {
            const auto& destination = boundaries.at(control::NativeBoundary::exit);
            result["http_return"] = {destination.identity,
                control::remote::digest(destination.identity_keys), 1, 0, false};
        }
        return result;
    }
    void validate_authorizations(const trust::NativeAuthorizations& authorizations) const{
        const auto expected=expected_authorizations();
        require(authorizations.size()==expected.size(),"unexpected native authorization roles");
        for(const auto& [role,value]:expected){
            const auto& actual=authorizations.at(role);
            require(actual.identity==value.identity && actual.key_hash==value.key_hash && actual.version>0,"native authorization identity/key binding rejected");
        }
    }
    std::map<std::string,std::string> values,authority_config;
    crypto::HybridPublicKeys authority{},allocation{},grant{},client{};
    std::vector<std::pair<std::string,std::string>> relays;
    std::uint64_t generation{};
private:
    Bytes capture(const std::filesystem::path& path,std::size_t bound){
        const auto bytes=control::remote::root_file(path,bound);captured.emplace(path,bytes);return bytes;
    }
    crypto::HybridPublicKeys pin(const std::filesystem::path& path){
        const auto bytes=capture(path,1984);require(bytes.size()==1984,"invalid public pin size");
        crypto::HybridPublicKeys keys;
        std::copy_n(bytes.begin(),32,keys.ed25519.begin());std::copy(bytes.begin()+32,bytes.end(),keys.ml_dsa_65.begin());
        return keys;
    }
    std::map<std::filesystem::path,Bytes> captured;
    control::NativeTrustResolver::Boundaries boundaries;
};
void verify(const Policy& policy,const std::filesystem::path& output){
    const auto now=control::native_credential_time();
    for(const auto& [id,instance]:policy.relays){
        Bytes wire;control::SignedNativeTrustSnapshot actual;
        require(control::read_native_public_snapshot(output/(id+".trust"),wire) && control::decode_native_trust_wire(wire,actual) &&
            control::verify_native_trust_snapshot(actual,policy.authority,id,instance,policy.generation,now),"signed publication verification failed");
        auto authorizations=policy.expected_authorizations();
        const auto& owner=actual.credentials.at(policy.values.at("client_id"));
        authorizations.at("client").allowed=!owner.revoked && owner.circuit_initiation_allowed;
        authorizations.at("client").expires_at=owner.expires_at;
        for(const auto& [role,boundary]:actual.boundaries){
            auto& state=authorizations.at(role==control::NativeBoundary::edge?"edge":"exit");
            state.allowed=!boundary.revoked;state.expires_at=boundary.expires_at;
        }
        if (auto state = authorizations.find("http_return"); state != authorizations.end()) {
            const auto& destination = actual.credentials.at(state->second.identity);
            state->second.allowed = !destination.revoked && destination.circuit_initiation_allowed;
            state->second.expires_at = destination.expires_at;
        }
        const auto expected=policy.snapshot(id,instance,actual.sequence,actual.issued_at,authorizations);
        Bytes expected_bytes,actual_bytes;
        require(control::encode_native_trust_snapshot(expected,expected_bytes) && control::encode_native_trust_snapshot(actual,actual_bytes) &&
            expected_bytes==actual_bytes,"publication differs from root authorization policy");
        control::NativeTrustResolver resolver(policy.authority);
        require(control::install_signed_native_trust(resolver,actual,policy.authority,id,instance,policy.generation,now) &&
            !control::install_signed_native_trust(resolver,actual,policy.authority,id,instance,policy.generation,now),"snapshot install/replay behavior failed");
        require(bool(resolver.resolve(policy.values.at("client_id"),now))==authorizations.at("client").permits(now),"client authorization state differs");
        for(const auto direction:{control::ExtensionGrantDirection::outbound,control::ExtensionGrantDirection::return_path})
            require(bool(resolver.resolve_authenticated_boundary(direction,now,control::NativeBoundaryAddressFamily::ipv4))==authorizations.at(direction==control::ExtensionGrantDirection::outbound?"exit":"edge").permits(now),"boundary authorization state differs");
        auto tampered=actual;tampered.signature.ml_dsa_65[0]^=1;
        require(!control::verify_native_trust_snapshot(tampered,policy.authority,id,instance,policy.generation,now) &&
            !control::verify_native_trust_snapshot(actual,policy.allocation,id,instance,policy.generation,now),"tampered signature or wrong authority accepted");
        std::cout<<"VERIFIED: "<<id<<" sequence="<<actual.sequence
            <<" client_allowed="<<authorizations.at("client").permits(now)
            <<" edge_allowed="<<authorizations.at("edge").permits(now)
            <<" exit_allowed="<<authorizations.at("exit").permits(now)<<"\n";
    }
    require(policy.current(),"public policy/pin changed during verification");
}
void load_authority(control::remote::Keys& keys,const Policy& policy){
    control::remote::load_private(keys,policy.authority_config.at("private_key_file"),policy.authority_config.at("public_key_file"));
    const auto role=std::filesystem::path(policy.authority_config.at("private_key_file")).parent_path()/"issuer.role";
    control::remote::Fd file{::open(role.c_str(),O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC)};
    struct stat info{};
    const std::string expected="version=1\nrole=trust-authority\n";
    require(file.value>=0 && ::fstat(file.value,&info)==0 && S_ISREG(info.st_mode) && info.st_uid==10001 &&
        info.st_nlink==1 && (info.st_mode&07777)==0600 && info.st_size==static_cast<off_t>(expected.size()),"unsafe or wrong authority role file");
    Bytes bytes(expected.size());
    std::size_t offset=0;
    while(offset<bytes.size()){
        const auto n=::read(file.value,bytes.data()+offset,bytes.size()-offset);
        if(n<0 && errno==EINTR)continue;
        require(n>0,"authority role read failed");offset+=static_cast<std::size_t>(n);
    }
    require(std::equal(bytes.begin(),bytes.end(),expected.begin()),"authority identity has wrong role");
}
}
int main(int argc,char** argv){
    try{
        require(argc==5 || argc==9,"usage: native-trust-publish publish|watch|verify POLICY SEQUENCES OUTPUT; authorize POLICY SEQUENCES OUTPUT ROLE VERSION ALLOWED EXPIRY");
        const std::string operation=argv[1];
        require(operation=="publish" || operation=="watch" || operation=="verify" || operation=="authorize","invalid publication operation");
        require((operation=="authorize")== (argc==9),"invalid operation arguments");
        Policy policy(argv[2]);
        if(operation=="authorize"){
            require(::geteuid()==0,"authorization administration requires root");
            const std::string role=argv[5];const auto version=number(argv[6]),allowed=number(argv[7]),expiry=number(argv[8]);
            const auto now=control::native_credential_time();
            require(version>0 && allowed<=1 && (allowed==0?expiry==0:expiry>now && expiry-now<=3600),"invalid authorization version/permission/expiry");
            const auto expected=policy.expected_authorizations();const auto& owner=expected.at(role);
            trust::NativeAuthorizationState state(policy.values.at("authorization_database"),control::remote::digest(policy.authority),policy.generation,true);
            require(policy.current(),"root policy changed before administration");
            state.update(role,owner.identity,owner.key_hash,version,allowed==1,expiry);
            std::cout<<"NATIVE_AUTHORIZATION_COMMITTED role="<<role<<" version="<<version<<" allowed="<<allowed<<"\n";return 0;
        }
        const std::filesystem::path output=argv[4];
        struct stat info{};
        require(output.is_absolute() && std::filesystem::canonical(output)==output && ::lstat(output.c_str(),&info)==0 &&
            S_ISDIR(info.st_mode) && info.st_uid==10001 && (info.st_mode&07777)==0755,"unsafe public snapshot directory");
        if(operation=="verify"){
            verify(policy,output);
            std::cout<<"PUBLIC TRUST VERIFICATION, REPLAY/TAMPER REJECTION AND ROOT POLICY MATCH PASS\n";return 0;
        }
        require(::geteuid()==10001 && ::getegid()==10001,"publisher requires control UID/GID 10001");
        control::remote::Keys keys;
        load_authority(keys,policy);
        trust::NativePublicationSequence sequence(argv[3],control::remote::digest(policy.authority));
        std::signal(SIGTERM,stop);std::signal(SIGINT,stop);
        do{
            {
            require(policy.current(),"root publication policy/pins changed; restart required");
            trust::NativeAuthorizationState state(policy.values.at("authorization_database"),control::remote::digest(policy.authority),policy.generation);
            const auto authorizations=state.read(policy.expected_authorizations());
            policy.validate_authorizations(authorizations);
            sequence.observe(authorizations);
            for(const auto& [id,instance]:policy.relays){
                const auto reserved=sequence.reserve(id);
                require(policy.current(),"root publication policy/pins changed before signing");
                auto snapshot=policy.snapshot(id,instance,reserved,control::native_credential_time(),authorizations);
                require(control::sign_native_trust_snapshot(snapshot,keys.ed,keys.pq),"Trust snapshot signing failed");
                control::NativeTrustPublisher publisher(policy.authority,id,instance,policy.generation,output/(id+".trust"),true);
                require(policy.current() && publisher.publish(snapshot,control::native_credential_time()),"durable Trust publication failed");
            }
            std::cout << "TRUST_PUBLICATION_PASS relays=" << policy.relays.size()
                      << " authorization_source=durable_database\n" << std::flush;
            } // Release the authorization read lock before waiting for the next cycle.
            if(operation=="publish")break;
            for(unsigned i=0;i<50 && running;++i)std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }while(running);
        return 0;
    }catch(const std::exception& error){std::cerr<<"TRUST PUBLICATION FAILED: "<<error.what()<<'\n';return 1;}
}
