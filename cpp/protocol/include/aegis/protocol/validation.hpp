#pragma once

#include <aegis/protocol/cell_header.hpp>

#include <cstdint>

namespace aegis::protocol {

enum class ValidationError : std::uint8_t
{
    none = 0,
    invalid_magic,
    unsupported_version,
    invalid_message_type,
    payload_too_large,
    invalid_payload_length
};

struct ValidationResult
{
    ValidationError error{ValidationError::none};

    [[nodiscard]]
    constexpr bool valid() const noexcept
    {
        return error == ValidationError::none;
    }
};

[[nodiscard]]
ValidationResult validate_header(const CellHeader& header);

} // namespace aegis::protocol
