#pragma once

#include <cstddef>
#include <cstdint>

namespace aegis::protocol {

inline constexpr std::uint32_t magic{0x41454749}; // "AEGI"
inline constexpr std::uint8_t version{1};

// Authenticated hybrid post-quantum protocol.
// Version 1 remains legacy-only during migration.
inline constexpr std::uint8_t hybrid_protocol_version{2};

inline constexpr std::size_t header_size{28};

inline constexpr std::uint32_t max_payload_size{
    64U * 1024U
};

} // namespace aegis::protocol
