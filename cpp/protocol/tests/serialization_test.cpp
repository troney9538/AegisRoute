#include <aegis/protocol/serialization.hpp>

#include <array>
#include <cassert>
#include <cstdint>
#include <iostream>

int main()
{
    using namespace aegis::protocol;

    CellHeader header{};

    header.magic_value = magic;
    header.protocol_version = version;
    header.message_type = MessageType::relay_data;
    header.flags = 0x1234;
    header.circuit_id = 0x0102030405060708ULL;
    header.sequence_number = 0x1112131415161718ULL;
    header.payload_length = 0x00010203U;

    const SerializedHeader bytes = serialize_header(header);

    constexpr std::array<std::uint8_t, header_size> expected{
        // Magic: 0x41454749 = "AEGI"
        0x41, 0x45, 0x47, 0x49,

        // Version and message type
        0x01, 0x03,

        // Flags: 0x1234
        0x12, 0x34,

        // Circuit ID: 0x0102030405060708
        0x01, 0x02, 0x03, 0x04,
        0x05, 0x06, 0x07, 0x08,

        // Sequence number: 0x1112131415161718
        0x11, 0x12, 0x13, 0x14,
        0x15, 0x16, 0x17, 0x18,

        // Payload length: 0x00010203
        0x00, 0x01, 0x02, 0x03
    };

    assert(bytes == expected);

    CellHeader decoded{};

    const bool success =
        deserialize_header(bytes, decoded);

    assert(success);

    assert(decoded.magic_value == header.magic_value);
    assert(decoded.protocol_version == header.protocol_version);
    assert(decoded.message_type == header.message_type);
    assert(decoded.flags == header.flags);
    assert(decoded.circuit_id == header.circuit_id);
    assert(decoded.sequence_number == header.sequence_number);
    assert(decoded.payload_length == header.payload_length);

    // Reject malformed header lengths without modifying output.
    CellHeader unchanged{};
    unchanged.circuit_id = 999;
    unchanged.sequence_number = 888;

    const std::array<std::uint8_t, header_size - 1> short_bytes{};

    const bool short_success =
        deserialize_header(short_bytes, unchanged);

    assert(!short_success);
    assert(unchanged.circuit_id == 999);
    assert(unchanged.sequence_number == 888);

    std::cout << "Serialized header: ";

    for (const auto byte : bytes) {
        constexpr char hex_digits[] = "0123456789ABCDEF";

        std::cout
            << hex_digits[(byte >> 4U) & 0x0FU]
            << hex_digits[byte & 0x0FU]
            << ' ';
    }

    std::cout << '\n';
    std::cout << "Serialization test passed\n";

    return 0;
}
