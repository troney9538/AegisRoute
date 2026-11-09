#pragma once

#include <aegis/protocol/cell_header.hpp>
#include <aegis/protocol/constants.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace aegis::protocol {

using SerializedHeader = std::array<std::uint8_t, header_size>;

[[nodiscard]]
SerializedHeader serialize_header(const CellHeader& header);

[[nodiscard]]
bool deserialize_header(
    std::span<const std::uint8_t> bytes,
    CellHeader& header
);

} // namespace aegis::protocol
