#pragma once

#include <aegis/common/types.hpp>
#include <aegis/protocol/constants.hpp>
#include <aegis/protocol/message_type.hpp>

#include <cstdint>

namespace aegis::protocol {

struct CellHeader
{
    std::uint32_t magic_value{magic};
    std::uint8_t protocol_version{version};
    MessageType message_type{MessageType::invalid};
    std::uint16_t flags{0};

    aegis::common::CircuitId circuit_id{0};
    aegis::common::SequenceNumber sequence_number{0};

    std::uint32_t payload_length{0};
};

} // namespace aegis::protocol
