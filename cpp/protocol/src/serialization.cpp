#include <aegis/protocol/serialization.hpp>

#include <cstddef>
#include <cstdint>

namespace aegis::protocol {

namespace {

void write_u16(
    SerializedHeader& bytes,
    std::size_t offset,
    std::uint16_t value)
{
    bytes[offset] =
        static_cast<std::uint8_t>((value >> 8U) & 0xFFU);

    bytes[offset + 1] =
        static_cast<std::uint8_t>(value & 0xFFU);
}

void write_u32(
    SerializedHeader& bytes,
    std::size_t offset,
    std::uint32_t value)
{
    for (std::size_t i = 0; i < 4; ++i) {
        const auto shift =
            static_cast<unsigned int>((3U - i) * 8U);

        bytes[offset + i] =
            static_cast<std::uint8_t>((value >> shift) & 0xFFU);
    }
}

void write_u64(
    SerializedHeader& bytes,
    std::size_t offset,
    std::uint64_t value)
{
    for (std::size_t i = 0; i < 8; ++i) {
        const auto shift =
            static_cast<unsigned int>((7U - i) * 8U);

        bytes[offset + i] =
            static_cast<std::uint8_t>((value >> shift) & 0xFFU);
    }
}

std::uint16_t read_u16(
    std::span<const std::uint8_t> bytes,
    std::size_t offset)
{
    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(bytes[offset]) << 8U) |
        static_cast<std::uint16_t>(bytes[offset + 1])
    );
}

std::uint32_t read_u32(
    std::span<const std::uint8_t> bytes,
    std::size_t offset)
{
    std::uint32_t value{0};

    for (std::size_t i = 0; i < 4; ++i) {
        value =
            (value << 8U) |
            static_cast<std::uint32_t>(bytes[offset + i]);
    }

    return value;
}

std::uint64_t read_u64(
    std::span<const std::uint8_t> bytes,
    std::size_t offset)
{
    std::uint64_t value{0};

    for (std::size_t i = 0; i < 8; ++i) {
        value =
            (value << 8U) |
            static_cast<std::uint64_t>(bytes[offset + i]);
    }

    return value;
}

} // namespace

SerializedHeader serialize_header(const CellHeader& header)
{
    SerializedHeader bytes{};

    write_u32(bytes, 0, header.magic_value);

    bytes[4] = header.protocol_version;
    bytes[5] = static_cast<std::uint8_t>(header.message_type);

    write_u16(bytes, 6, header.flags);
    write_u64(bytes, 8, header.circuit_id);
    write_u64(bytes, 16, header.sequence_number);
    write_u32(bytes, 24, header.payload_length);

    return bytes;
}

bool deserialize_header(
    std::span<const std::uint8_t> bytes,
    CellHeader& header)
{
    if (bytes.size() != header_size) {
        return false;
    }

    CellHeader decoded{};

    decoded.magic_value = read_u32(bytes, 0);
    decoded.protocol_version = bytes[4];
    decoded.message_type =
        static_cast<MessageType>(bytes[5]);
    decoded.flags = read_u16(bytes, 6);
    decoded.circuit_id = read_u64(bytes, 8);
    decoded.sequence_number = read_u64(bytes, 16);
    decoded.payload_length = read_u32(bytes, 24);

    header = decoded;

    return true;
}

} // namespace aegis::protocol
