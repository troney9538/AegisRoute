#pragma once
#include <aegis/control/native_remote_channel.hpp>
#include <aegis/control/controller_circuit_lifecycle.hpp>
#include <aegis/control/native_credential_wire.hpp>
#include <aegis/control/native_route_trust_files.hpp>
namespace aegis::control::remote {
// Operations 1 and 2 retain their deployed wire format.
inline constexpr std::uint8_t open_http_transaction = 3;
inline constexpr std::uint8_t fetch_http_terminal = 4;
inline constexpr std::uint8_t open_http_return = 5;

struct Request {
    std::uint8_t operation{1};
    ExtensionGrantDirection direction{};
    std::uint8_t hops{};
    Nonce nonce{};
    Nonce transaction_id{};
};

inline bool uses_http_transaction(std::uint8_t operation) {
    return operation == open_http_transaction ||
           operation == fetch_http_terminal ||
           operation == open_http_return;
}

inline Bytes encode_request(const Request& request) {
    const bool correlated = uses_http_transaction(request.operation);
    require(correlated ? request.transaction_id != Nonce{}
                       : request.transaction_id == Nonce{},
            "invalid remote transaction ID");

    Bytes bytes{request.operation, static_cast<std::uint8_t>(request.direction),
                request.hops};
    bytes.insert(bytes.end(), request.nonce.begin(), request.nonce.end());
    if (correlated) {
        bytes.insert(bytes.end(), request.transaction_id.begin(),
                     request.transaction_id.end());
    }
    return bytes;
}

inline Request decode_request(const Bytes& bytes) {
    constexpr auto legacy_size = 3 + Nonce{}.size();
    require(!bytes.empty(), "invalid remote request size");
    const bool correlated = uses_http_transaction(bytes[0]);
    require(bytes.size() == legacy_size + (correlated ? Nonce{}.size() : 0),
            "invalid remote request size");

    Request value;
    value.operation = bytes[0];
    value.direction = static_cast<ExtensionGrantDirection>(bytes[1]);
    value.hops = bytes[2];
    std::copy_n(bytes.begin() + 3, value.nonce.size(), value.nonce.begin());
    if (correlated) {
        std::copy_n(bytes.begin() + legacy_size, value.transaction_id.size(),
                    value.transaction_id.begin());
        require(value.transaction_id != Nonce{}, "invalid remote transaction ID");
    }
    return value;
}
inline void text(Bytes& bytes,const std::string& value){
    require(!value.empty() && value.size()<=128,"invalid remote text size");
    bytes.push_back(static_cast<std::uint8_t>(value.size()));
    bytes.insert(bytes.end(),value.begin(),value.end());
}
inline void blob(Bytes& bytes,const Bytes& value,std::size_t maximum){
    require(!value.empty() && value.size()<=maximum,"invalid remote blob size");
    number(bytes,value.size(),4);
    bytes.insert(bytes.end(),value.begin(),value.end());
}
struct Reply {
    std::uint8_t status{};
    Nonce request_nonce{};
    std::string session;
    ExtensionGrantDirection direction{};
    std::uint64_t generation{},expires{};
    std::vector<std::uint64_t> hop_ids;
    std::vector<std::string> relay_ids;
    std::vector<Bytes> trust_wires;
    NativeCredentialSet credentials;
};
inline Bytes encode_reply(const Reply& value){
    if(value.status!=0)return {value.status};
    require(value.hop_ids.size()>=3 && value.hop_ids.size()<=4 && value.relay_ids.size()==value.hop_ids.size() && value.trust_wires.size()==value.hop_ids.size(),"invalid retained remote route");
    Bytes bytes{0};
    bytes.insert(bytes.end(),value.request_nonce.begin(),value.request_nonce.end());
    text(bytes,value.session);
    bytes.push_back(static_cast<std::uint8_t>(value.direction));
    bytes.push_back(static_cast<std::uint8_t>(value.hop_ids.size()));
    number(bytes,value.generation);
    number(bytes,value.expires);
    for(auto id:value.hop_ids)number(bytes,id);
    for(const auto& id:value.relay_ids)text(bytes,id);
    for(const auto& wire:value.trust_wires)blob(bytes,wire,65536);
    Bytes credentials;
    require(encode_native_credential_wire(value.credentials,credentials),"credential encoding failed");
    blob(bytes,credentials,max_native_credential_wire_size);
    require(bytes.size()<=Channel::maximum_plaintext,"remote reply exceeds limit");
    return bytes;
}
class Reader final {
public:
    explicit Reader(const Bytes& bytes):bytes_(bytes){}
    std::span<const std::uint8_t> take(std::size_t size){require(size<=bytes_.size()-offset_,"truncated remote reply");
    const auto value=std::span<const std::uint8_t>{bytes_}.subspan(offset_,size);
    offset_+=size;
    return value;
    }
    std::uint64_t value(unsigned width=8){std::uint64_t result{};
    for(auto byte:take(width))result=(result<<8)|byte;
    return result;
    }
    std::string text(){const auto size=value(1);
    require(size>0 && size<=128,"invalid reply text");
    const auto bytes=take(size);
    return {bytes.begin(),bytes.end()};
    }
    Bytes blob(std::size_t maximum){const auto size=value(4);
    require(size>0 && size<=maximum,"invalid reply blob");
    const auto bytes=take(size);
    return {bytes.begin(),bytes.end()};
    }
    bool done() const{return offset_==bytes_.size();
    }
private:const Bytes& bytes_;
std::size_t offset_{};
};
inline Reply decode_reply(const Bytes& bytes){
    Reader reader(bytes);
    Reply value;
    value.status=static_cast<std::uint8_t>(reader.value(1));
    if(value.status!=0){require(reader.done(),"unexpected denied-response data");
    return value;
    }
    const auto nonce=reader.take(32);
    std::copy(nonce.begin(),nonce.end(),value.request_nonce.begin());
    value.session=reader.text();
    value.direction=static_cast<ExtensionGrantDirection>(reader.value(1));
    const auto count=reader.value(1);
    require(count>=3 && count<=4,"invalid remote hop count");
    value.generation=reader.value();
    value.expires=reader.value();
    for(unsigned i=0;i<count;++i)value.hop_ids.push_back(reader.value());
    for(unsigned i=0;i<count;++i)value.relay_ids.push_back(reader.text());
    require(valid_controller_route(value.relay_ids),"invalid remote relay list");
    for(unsigned i=0;i<count;++i)value.trust_wires.push_back(reader.blob(65536));
    const auto wire=reader.blob(max_native_credential_wire_size);
    require(reader.done() && decode_native_credential_wire(wire,value.credentials),"invalid remote credential response");
    return value;
}
inline NativeRouteTrustFiles verify_trust(const Reply& reply,const HybridPublicKeys& authority,const std::string& peer,const HybridPublicKeys& keys){
    const auto now=native_credential_time();
    NativeRouteTrustFiles result;
    require(reply.trust_wires.size()==reply.relay_ids.size(),"missing remote Trust record");
    for(std::size_t i=0;i<reply.trust_wires.size();++i){
        SignedNativeTrustSnapshot snapshot;
        require(decode_native_trust_wire(reply.trust_wires[i],snapshot) && verify_native_trust_snapshot(snapshot,authority,
            reply.relay_ids[i],snapshot.trust.relay_instance_id,reply.generation,now),"remote Trust authority/instance proof rejected");
        NativeTrustResolver resolver(authority);
        require(install_signed_native_trust(resolver,snapshot,authority,reply.relay_ids[i],snapshot.trust.relay_instance_id,reply.generation,now),"remote Trust install rejected");
        const auto owner=resolver.resolve(peer,now);
        require(owner && same_native_credential_keys(owner->initiator_keys,keys),"remote initiator revoked or substituted");
        result.relays.push_back(owner->relay_trust);
        result.expires_at=std::min(result.expires_at,snapshot.expires_at);
        const auto credential=snapshot.credentials.find(peer);
        require(credential!=snapshot.credentials.end(),"missing Trust owner");
        result.expires_at=std::min(result.expires_at,credential->second.expires_at);
        if(i+1==reply.trust_wires.size()){
            const auto boundary=resolver.resolve_authenticated_boundary(reply.direction,now,NativeBoundaryAddressFamily::ipv4);
            require(boundary.has_value(),"remote signed boundary identity rejected");
            result.terminal=boundary->terminal_trust;
            result.expires_at=std::min(result.expires_at,boundary->expires_at);
        }
    }
    return result;
}
inline void verify_reply(const Reply& reply,const Request& request,const Config& cfg,const HybridPublicKeys& keys,const HybridPublicKeys& authority){
    require(reply.status==0 && reply.request_nonce==request.nonce && reply.direction==request.direction && reply.hop_ids.size()==request.hops &&
        reply.credentials.delivery_nonce==request.nonce && reply.credentials.inventory_generation==reply.generation && reply.credentials.expires_at<=reply.expires,"remote session binding rejected");
    const auto trust=verify_trust(reply,authority,cfg.peer,keys);
    require(reply.credentials.expires_at<=trust.expires_at && verify_native_credential_set(reply.credentials,reply.session,cfg.peer,keys,request.direction,
        trust.relays,trust.terminal,native_credential_time()),"remote credential assembly rejected");
    for(std::size_t i=0;i<reply.hop_ids.size();++i){
        const auto id=i<reply.credentials.intermediates.size()?reply.credentials.intermediates[i].allocation.expected_binding.circuit_id:reply.credentials.terminal.binding.circuit_id;
        require(id==reply.hop_ids[i],"remote retained circuit mapping mismatch");
    }
}
} // namespace aegis::control::remote
