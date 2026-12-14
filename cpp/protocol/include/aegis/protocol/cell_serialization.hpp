#pragma once

#include <aegis/protocol/cell.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace aegis::protocol {

using SerializedCell = std::vector<std::uint8_t>;

enum class CellSerializeError : std::uint8_t
{
    none = 0,
    payload_too_large,
    invalid_header
};

struct CellSerializeResult
{
    CellSerializeError error{CellSerializeError::none};
    SerializedCell bytes{};

    [[nodiscard]]
    constexpr bool success() const noexcept
    {
        return error == CellSerializeError::none;
    }
};

enum class CellParseError : std::uint8_t
{
    none = 0,
    incomplete_header,
    invalid_header,
    incomplete_payload
};

struct CellParseResult
{
    CellParseError error{CellParseError::none};
    std::size_t bytes_consumed{0};

    [[nodiscard]]
    constexpr bool success() const noexcept
    {
        return error == CellParseError::none;
    }
};

[[nodiscard]]
CellSerializeResult serialize_cell(const Cell& cell);

[[nodiscard]]
CellParseResult deserialize_cell(
    std::span<const std::uint8_t> bytes,
    Cell& cell
);

} // namespace aegis::protocol
