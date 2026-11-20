#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace aegis::persistence {

using ReplaySequenceBytes = std::array<std::uint8_t, 8>;

// Encode the complete uint64_t range as eight big-endian bytes.
//
// Fixed-width big-endian encoding preserves unsigned ordering
// when values are compared byte by byte.
[[nodiscard]]
constexpr ReplaySequenceBytes encode_replay_sequence(
    std::uint64_t sequence_number
) noexcept
{
    ReplaySequenceBytes result{};

    for (std::size_t i = 0; i < result.size(); ++i) {
        const auto shift = static_cast<unsigned>(
            (result.size() - 1 - i) * 8
        );

        result[i] = static_cast<std::uint8_t>(
            (sequence_number >> shift) & 0xFFU
        );
    }

    return result;
}

// Decode exactly eight bytes.
//
// Returns false for an invalid length and leaves output unchanged.
// A zero sequence can be decoded, but replay acceptance must reject it.
[[nodiscard]]
constexpr bool decode_replay_sequence(
    std::span<const std::uint8_t> encoded,
    std::uint64_t& sequence_number
) noexcept
{
    if (encoded.size() != 8) {
        return false;
    }

    std::uint64_t result = 0;

    for (const auto byte : encoded) {
        result = (result << 8) |
                 static_cast<std::uint64_t>(byte);
    }

    sequence_number = result;
    return true;
}

} // namespace aegis::persistence
