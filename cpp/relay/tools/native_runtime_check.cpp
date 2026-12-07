#include "../src/native_runtime.hpp"
#include "../src/native_trust_runtime.hpp"
#include <aegis/control/native_remote_channel.hpp>
#include <pwd.h>
#include <set>

int main(int argc,char** argv){
    try{
        using namespace aegis;
        using control::remote::require;
        require(argc==6,"usage: native-runtime-check ROOT_CONFIG EXPECT_START EXPECT_CLIENT EXPECT_BOUNDARIES no-listener");
        const auto* account=::getpwnam("aegis-relay");
        require(account && ::geteuid()==account->pw_uid && ::geteuid()!=0,"runtime check requires aegis-relay service account");
        const auto expected=[](const char* text){
            require(std::string_view{text}=="0" || std::string_view{text}=="1","expected value must be 0 or 1");
            return std::string_view{text}=="1";
        };
        const bool start=expected(argv[2]),client=expected(argv[3]),boundaries=expected(argv[4]);
        require(std::string_view{argv[5]}=="no-listener","explicit no-listener diagnostic required");
        const auto bytes=control::remote::root_file(argv[1],16384);
        const std::string text(bytes.begin(),bytes.end());
        std::map<std::string,std::string> fields;
        std::size_t offset=0;
        while(offset<text.size()){
            const auto end=text.find('\n',offset);
            const auto line=text.substr(offset,end==std::string::npos?text.size()-offset:end-offset);
            const auto equal=line.find('=');
            require(equal!=std::string::npos && equal>0 && equal+1<line.size() && fields.emplace(line.substr(0,equal),line.substr(equal+1)).second,"invalid runtime configuration");
            offset=end==std::string::npos?text.size():end+1;
        }
        const std::set<std::string> mandatory={"relay_id","relay_instance_id","client_id","relay_public_key",
            "AEGIS_RELAY_HYBRID_KEY_FILE","AEGIS_RELAY_PROBE_INSTANCE_ID","AEGIS_NATIVE_ROUTING","AEGIS_NATIVE_REPLAY_DATABASE","AEGIS_NATIVE_STORAGE_POLICY",
            "AEGIS_NATIVE_TRUST_AUTHORITY_PIN","AEGIS_NATIVE_TRUST_SNAPSHOT","AEGIS_NATIVE_TRUST_REPLAY_DATABASE","AEGIS_NATIVE_TRUST_GENERATION"};
        auto supplied=mandatory;
        if(fields.contains("AEGIS_NATIVE_TRUST_PUBLISHER_UID"))supplied.insert("AEGIS_NATIVE_TRUST_PUBLISHER_UID");
        std::set<std::string> actual;
        for(const auto& [key,value]:fields){(void)value;actual.insert(key);}
        require(actual==supplied,"unknown or missing runtime fields");
        for(const auto* key:{"AEGIS_NATIVE_TRUST_PUBLISHER_UID","AEGIS_EXTENSION_LAB_BINDING","AEGIS_EXTENSION_LAB_ISSUER_PIN"})
            require(::unsetenv(key)==0,"failed to clear diagnostic environment");
        for(const auto& [key,value]:fields)if(key.starts_with("AEGIS_"))require(::setenv(key.c_str(),value.c_str(),1)==0,"runtime environment setup failed");
        require(fields.at("AEGIS_NATIVE_ROUTING")=="1","explicit native mode required");
        require(fields.at("AEGIS_RELAY_PROBE_INSTANCE_ID")==fields.at("relay_instance_id"),"relay instance configuration mismatch");
        control::remote::Keys signing;
        control::remote::load_private(signing,fields.at("AEGIS_RELAY_HYBRID_KEY_FILE"),fields.at("relay_public_key"));
        relay::NativeRuntime native;
        require(native.initialize(false,false) && native.enabled(),"relay-owned allocation storage initialization failed");
        relay::NativeTrustRuntime trust;
        const bool initialized=trust.initialize(fields.at("relay_id"),fields.at("relay_instance_id"));
        require(initialized==start,"unexpected Trust runtime startup result");
        if(!initialized){std::cout<<"EXPECTED_TRUST_STARTUP_REJECTION relay="<<fields.at("relay_id")<<"\n";return 0;}
        require(bool(trust.resolve(fields.at("client_id")))==client,"unexpected relay client authorization");
        for(const auto direction:{control::ExtensionGrantDirection::outbound,control::ExtensionGrantDirection::return_path})
            require(bool(trust.resolve_authenticated_boundary(direction,control::NativeBoundaryAddressFamily::ipv4))==boundaries,"unexpected relay boundary authorization");
        std::cout<<"RELAY_NATIVE_RUNTIME_READY relay="<<fields.at("relay_id")<<" uid="<<::geteuid()
            <<" client_allowed="<<client<<" boundaries_allowed="<<boundaries<<" listener_opened=0\n";
        return 0;
    }catch(const std::exception& error){std::cerr<<"RELAY RUNTIME CHECK FAILED: "<<error.what()<<'\n';return 1;}
}
