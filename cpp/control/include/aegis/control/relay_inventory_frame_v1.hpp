#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace aegis::control {

inline constexpr std::uint32_t max_relay_inventory_bytes_v1 = 600U * 1024U;
using RelayInventoryLengthV1 = std::array<std::uint8_t, 4>;

[[nodiscard]] inline bool encode_relay_inventory_length_v1(
    std::size_t length, RelayInventoryLengthV1& output)
{
    if (length == 0 || length > max_relay_inventory_bytes_v1)
        return false;

    output = {
        static_cast<std::uint8_t>(length >> 24U),
        static_cast<std::uint8_t>(length >> 16U),
        static_cast<std::uint8_t>(length >> 8U),
        static_cast<std::uint8_t>(length),
    };
    return true;
}

[[nodiscard]] inline bool decode_relay_inventory_length_v1(
    std::span<const std::uint8_t, 4> bytes, std::uint32_t& output)
{
    std::uint32_t length = 0;
    for (auto byte : bytes)
        length = (length << 8U) | byte;

    if (length == 0 || length > max_relay_inventory_bytes_v1)
        return false;

    output = length;
    return true;
}

} // namespace aegis::control
