#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace aegis::trust {

inline constexpr std::uint32_t admin_protocol_magic_v1 =
    0x41475431U; // "AGT1"

inline constexpr std::uint8_t admin_protocol_version_v1 = 1;

inline constexpr std::size_t admin_frame_header_size_v1 = 12;
inline constexpr std::uint32_t admin_max_payload_size_v1 = 65536;

enum class AdminRequestTypeV1 : std::uint8_t {
    status = 1,
    install_credential = 2,
    rotate_credential = 3,
    revoke_reporter = 4
};

enum class AdminFrameResultV1 {
    valid,
    invalid_magic,
    unsupported_version,
    invalid_operation,
    invalid_flags,
    invalid_length
};

struct AdminFrameHeaderV1 {
    AdminRequestTypeV1 operation{};
    std::uint32_t payload_length{};
};

[[nodiscard]]
inline constexpr std::uint32_t read_u32_be_v1(
    std::span<const std::uint8_t, 4> bytes
) noexcept
{
    return
        (static_cast<std::uint32_t>(bytes[0]) << 24) |
        (static_cast<std::uint32_t>(bytes[1]) << 16) |
        (static_cast<std::uint32_t>(bytes[2]) << 8) |
        static_cast<std::uint32_t>(bytes[3]);
}

[[nodiscard]]
inline AdminFrameResultV1 parse_admin_frame_header_v1(
    std::span<const std::uint8_t> input,
    AdminFrameHeaderV1& output
) noexcept
{
    output = {};

    if (input.size() != admin_frame_header_size_v1)
        return AdminFrameResultV1::invalid_length;

    const auto magic = read_u32_be_v1(
        std::span<const std::uint8_t, 4>(input.data(), 4)
    );

    if (magic != admin_protocol_magic_v1)
        return AdminFrameResultV1::invalid_magic;

    if (input[4] != admin_protocol_version_v1)
        return AdminFrameResultV1::unsupported_version;

    const auto operation =
        static_cast<AdminRequestTypeV1>(input[5]);

    switch (operation) {
        case AdminRequestTypeV1::status:
        case AdminRequestTypeV1::install_credential:
        case AdminRequestTypeV1::rotate_credential:
        case AdminRequestTypeV1::revoke_reporter:
            break;
        default:
            return AdminFrameResultV1::invalid_operation;
    }

    if (input[6] != 0 || input[7] != 0)
        return AdminFrameResultV1::invalid_flags;

    const auto payload_length = read_u32_be_v1(
        std::span<const std::uint8_t, 4>(input.data() + 8, 4)
    );

    if (payload_length > admin_max_payload_size_v1)
        return AdminFrameResultV1::invalid_length;

    if (operation == AdminRequestTypeV1::status &&
        payload_length != 0)
        return AdminFrameResultV1::invalid_length;

    if (operation != AdminRequestTypeV1::status &&
        payload_length == 0)
        return AdminFrameResultV1::invalid_length;

    output.operation = operation;
    output.payload_length = payload_length;

    return AdminFrameResultV1::valid;
}

} // namespace aegis::trust
