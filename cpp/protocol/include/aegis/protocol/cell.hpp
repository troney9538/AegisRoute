#pragma once

#include <aegis/protocol/cell_header.hpp>

#include <cstdint>
#include <vector>

namespace aegis::protocol {

using Payload = std::vector<std::uint8_t>;

struct Cell
{
    CellHeader header{};
    Payload payload{};
};

} // namespace aegis::protocol
