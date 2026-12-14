#pragma once

#include <aegis/protocol/authenticated_retirement.hpp>

namespace aegis::relay {

inline bool verify_retirement(
    const aegis::protocol::Cell& cell,
    std::string_view relay_id,
    const aegis::crypto::HopKey& key)
{
    return aegis::protocol::verify_authenticated_retirement(
        cell, relay_id, key);
}

} // namespace aegis::relay
