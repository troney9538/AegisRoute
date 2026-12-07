#pragma once
#include "native_process_fixture.hpp"
#include <aegis/control/native_route_trust_files.hpp>
#include <aegis/control/native_remote_channel.hpp>

namespace controller_circuit_fixture {
namespace nf=native_process_fixture;
inline const nf::Bytes payload{'A','E','G','I','S','-','C','O','N','T','R','O','L','L','E','R','-','D','A','T','A'};
inline std::vector<std::string> relay_ids(const aegis::control::NativeCredentialSet& credentials){
    std::vector<std::string> ids;
    for(const auto& hop:credentials.intermediates)ids.push_back(hop.allocation.expected_binding.relay_id);
    ids.push_back(credentials.terminal.binding.relay_id);
    return ids;
}
inline aegis::control::NativeRouteTrustFiles trust(const nf::fs::path& root,const aegis::control::NativeCredentialSet& credentials){
    const auto owner=aegis::control::load_native_client_pin("/etc/aegisroute/native-clients/aegis-client.conf");
    nf::require(owner && owner->initiator_id==credentials.initiator_id &&
        aegis::control::same_native_credential_keys(owner->keys,credentials.initiator_keys),"pinned local client identity");
    aegis::crypto::HybridPublicKeys authority;
    nf::require(aegis::control::read_native_authority_pin(root/"authority.pub",authority),"root-protected fixture authority pin");
    const auto view=aegis::control::read_native_route_trust_files(root/"trust",authority,relay_ids(credentials),
        credentials.inventory_generation,owner->initiator_id,owner->keys,credentials.direction,false);
    nf::require(view.has_value() && aegis::control::verify_native_credential_set(credentials,credentials.session_id,
        owner->initiator_id,owner->keys,credentials.direction,view->relays,view->terminal,aegis::control::native_credential_time()),
        "actual Controller credential verification against independent signed Trust");
    return *view;
}
inline std::uint64_t hop_id(const aegis::control::NativeCredentialSet& credentials,std::size_t i){
    return i<credentials.intermediates.size()?credentials.intermediates[i].allocation.expected_binding.circuit_id:credentials.terminal.binding.circuit_id;
}
}
