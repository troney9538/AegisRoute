#pragma once

#include <cstdint>

namespace aegis::protocol {

enum class MessageType : std::uint8_t
{
    invalid = 0,

    circuit_create = 1,
    circuit_created = 2,

    relay_data = 3,

    circuit_destroy = 4,

    heartbeat = 5,
    error = 6,

    circuit_extend = 7,
    circuit_extended = 8,
    circuit_confirm = 9,
    circuit_confirmed = 10,
    circuit_retire = 11
};

} // namespace aegis::protocol
