#pragma once
#include <aegis/control/relay_probe_message_v1.hpp>
namespace aegis::control {
inline bool encode_native_boundary_readiness(std::string_view role,std::string_view identity,
    std::string_view instance,const RelayProbeNonceV1& nonce,std::vector<std::uint8_t>& output)
{
    if((role!="edge" && role!="exit") || identity.empty() || identity.size()>128 || instance.empty() || instance.size()>128)return false;
    std::vector<std::uint8_t> bytes;
    if(!detail::append_string(bytes,"AegisRoute/NativeBoundaryReadiness/v1") ||
        !detail::append_string(bytes,role) || !detail::append_string(bytes,identity) || !detail::append_string(bytes,instance))return false;
    bytes.insert(bytes.end(),nonce.begin(),nonce.end());output=std::move(bytes);return true;
}
}
