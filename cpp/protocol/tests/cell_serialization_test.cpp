#include <aegis/protocol/cell_serialization.hpp>
#include <aegis/protocol/constants.hpp>
#include <aegis/protocol/message_type.hpp>

#include <array>
#include <cassert>
#include <cstdint>
#include <iostream>
#include <string_view>

int main()
{
    using namespace aegis::protocol;

    constexpr std::string_view test_message{
        "AEGISROUTE TEST MESSAGE 001"
    };

    static_assert(test_message.size() == 27);

    Cell cell{};

    cell.header.message_type = MessageType::relay_data;
    cell.header.flags = 0x1234;
    cell.header.circuit_id = 0x0102030405060708ULL;
    cell.header.sequence_number = 0x1112131415161718ULL;

    // Deliberately wrong. serialize_cell() must derive this
    // value from the actual payload instead.
    cell.header.payload_length = 999;

    cell.payload.assign(
        test_message.begin(),
        test_message.end()
    );

    const CellSerializeResult serialize_result =
        serialize_cell(cell);

    assert(serialize_result.success());
    assert(
        serialize_result.error ==
        CellSerializeError::none
    );

    const SerializedCell& bytes =
        serialize_result.bytes;

    assert(bytes.size() == header_size + test_message.size());
    assert(bytes.size() == 55);

    constexpr std::array<std::uint8_t, header_size> expected_header{
        // Magic: "AEGI"
        0x41, 0x45, 0x47, 0x49,

        // Version and relay_data
        0x01, 0x03,

        // Flags
        0x12, 0x34,

        // Circuit ID
        0x01, 0x02, 0x03, 0x04,
        0x05, 0x06, 0x07, 0x08,

        // Sequence number
        0x11, 0x12, 0x13, 0x14,
        0x15, 0x16, 0x17, 0x18,

        // Actual payload length: 27 = 0x0000001B
        0x00, 0x00, 0x00, 0x1B
    };

    for (std::size_t i = 0; i < expected_header.size(); ++i) {
        assert(bytes[i] == expected_header[i]);
    }

    for (std::size_t i = 0; i < test_message.size(); ++i) {
        assert(
            bytes[header_size + i] ==
            static_cast<std::uint8_t>(test_message[i])
        );
    }

    // serialize_cell() must not modify the caller's Cell.
    assert(cell.header.payload_length == 999);

    std::cout << "Serialized cell size: "
              << bytes.size()
              << " bytes\n";

    std::cout << "Payload bytes: ";

    for (std::size_t i = header_size; i < bytes.size(); ++i) {
        std::cout << static_cast<char>(bytes[i]);
    }

    std::cout << '\n';
    std::cout << "Cell serialization test passed\n";

    // Serializer must fail closed when the payload exceeds
    // the protocol maximum.
    Cell oversized_cell{};

    oversized_cell.header.message_type =
        MessageType::relay_data;

    oversized_cell.payload.resize(
        max_payload_size + 1,
        0xAA
    );

    const CellSerializeResult oversized_result =
        serialize_cell(oversized_cell);

    assert(!oversized_result.success());
    assert(
        oversized_result.error ==
        CellSerializeError::payload_too_large
    );
    assert(oversized_result.bytes.empty());

    std::cout << "Oversized payload rejection passed\n";

    // Outgoing cells with unknown message types must fail closed.
    Cell invalid_outgoing = cell;
    invalid_outgoing.header.message_type =
        static_cast<MessageType>(0xFFU);

    const CellSerializeResult invalid_outgoing_result =
        serialize_cell(invalid_outgoing);

    assert(!invalid_outgoing_result.success());
    assert(
        invalid_outgoing_result.error ==
        CellSerializeError::invalid_header
    );
    assert(invalid_outgoing_result.bytes.empty());

    std::cout << "Invalid outgoing message rejection passed\n";

    // Outgoing cells must reject incorrect protocol magic.
    Cell invalid_outgoing_magic = cell;
    invalid_outgoing_magic.header.magic_value = 0xDEADBEEFU;

    const auto invalid_magic_result =
        serialize_cell(invalid_outgoing_magic);

    assert(!invalid_magic_result.success());
    assert(
        invalid_magic_result.error ==
        CellSerializeError::invalid_header
    );
    assert(invalid_magic_result.bytes.empty());

    std::cout << "Invalid outgoing magic rejection passed\n";

    // Outgoing cells must reject unsupported protocol versions.
    Cell invalid_outgoing_version = cell;
    invalid_outgoing_version.header.protocol_version =
        static_cast<std::uint8_t>(version + 1U);

    const auto invalid_outgoing_version_result =
        serialize_cell(invalid_outgoing_version);

    assert(!invalid_outgoing_version_result.success());
    assert(
        invalid_outgoing_version_result.error ==
        CellSerializeError::invalid_header
    );
    assert(invalid_outgoing_version_result.bytes.empty());

    std::cout << "Invalid outgoing version rejection passed\n";


    //
    // deserialize_cell() tests
    //

    // 1. Exact complete cell.
    Cell decoded{};

    const CellParseResult exact_result =
        deserialize_cell(bytes, decoded);

    assert(exact_result.success());
    assert(exact_result.error == CellParseError::none);
    assert(exact_result.bytes_consumed == 55);

    assert(decoded.header.magic_value == magic);
    assert(decoded.header.protocol_version == version);
    assert(decoded.header.message_type == MessageType::relay_data);
    assert(decoded.header.flags == 0x1234);
    assert(decoded.header.circuit_id == 0x0102030405060708ULL);
    assert(decoded.header.sequence_number == 0x1112131415161718ULL);
    assert(decoded.header.payload_length == 27);

    assert(decoded.payload.size() == test_message.size());

    for (std::size_t i = 0; i < test_message.size(); ++i) {
        assert(
            decoded.payload[i] ==
            static_cast<std::uint8_t>(test_message[i])
        );
    }

    std::cout << "Exact cell parse passed\n";

    // Sentinel destination used to prove failed parsing does not
    // modify the caller's existing Cell.
    Cell sentinel{};

    sentinel.header.circuit_id = 9999;
    sentinel.header.sequence_number = 8888;
    sentinel.payload = {0xAA, 0xBB, 0xCC};

    // 2. Incomplete header.
    const auto short_header =
        std::span<const std::uint8_t>(
            bytes.data(),
            header_size - 1
        );

    const CellParseResult incomplete_header_result =
        deserialize_cell(short_header, sentinel);

    assert(!incomplete_header_result.success());
    assert(
        incomplete_header_result.error ==
        CellParseError::incomplete_header
    );
    assert(incomplete_header_result.bytes_consumed == 0);

    assert(sentinel.header.circuit_id == 9999);
    assert(sentinel.header.sequence_number == 8888);
    assert(
        sentinel.payload ==
        Payload({0xAA, 0xBB, 0xCC})
    );

    std::cout << "Incomplete header rejection passed\n";

    // 3. Complete valid header but truncated payload.
    const auto truncated_payload =
        std::span<const std::uint8_t>(
            bytes.data(),
            bytes.size() - 1
        );

    const CellParseResult incomplete_payload_result =
        deserialize_cell(truncated_payload, sentinel);

    assert(!incomplete_payload_result.success());
    assert(
        incomplete_payload_result.error ==
        CellParseError::incomplete_payload
    );
    assert(incomplete_payload_result.bytes_consumed == 0);

    assert(sentinel.header.circuit_id == 9999);
    assert(sentinel.header.sequence_number == 8888);
    assert(
        sentinel.payload ==
        Payload({0xAA, 0xBB, 0xCC})
    );

    std::cout << "Incomplete payload rejection passed\n";

    // 4. Invalid header: corrupt the first magic byte.
    SerializedCell invalid_magic = bytes;
    invalid_magic[0] = 0x00;

    const CellParseResult invalid_header_result =
        deserialize_cell(invalid_magic, sentinel);

    assert(!invalid_header_result.success());
    assert(
        invalid_header_result.error ==
        CellParseError::invalid_header
    );
    assert(invalid_header_result.bytes_consumed == 0);

    assert(sentinel.header.circuit_id == 9999);
    assert(sentinel.header.sequence_number == 8888);
    assert(
        sentinel.payload ==
        Payload({0xAA, 0xBB, 0xCC})
    );

    std::cout << "Invalid header rejection passed\n";

    // 5. A complete cell followed by bytes belonging to a
    // future cell. deserialize_cell() must consume only the
    // first complete cell.
    SerializedCell with_trailing_bytes = bytes;

    with_trailing_bytes.push_back(0xDE);
    with_trailing_bytes.push_back(0xAD);
    with_trailing_bytes.push_back(0xBE);
    with_trailing_bytes.push_back(0xEF);

    Cell trailing_decoded{};

    const CellParseResult trailing_result =
        deserialize_cell(
            with_trailing_bytes,
            trailing_decoded
        );

    assert(trailing_result.success());
    assert(trailing_result.error == CellParseError::none);
    assert(trailing_result.bytes_consumed == 55);

    assert(with_trailing_bytes.size() == 59);
    assert(trailing_decoded.payload == decoded.payload);

    std::cout << "Trailing-byte parse passed\n";

    // 6. Unsupported protocol version.
    SerializedCell invalid_version = bytes;
    invalid_version[4] = 0xFF;

    Cell version_sentinel{};
    version_sentinel.header.circuit_id = 7777;

    const CellParseResult invalid_version_result =
        deserialize_cell(
            invalid_version,
            version_sentinel
        );

    assert(!invalid_version_result.success());
    assert(
        invalid_version_result.error ==
        CellParseError::invalid_header
    );
    assert(invalid_version_result.bytes_consumed == 0);
    assert(version_sentinel.header.circuit_id == 7777);

    std::cout << "Unsupported version rejection passed\n";

    // 7. Unknown message type.
    SerializedCell invalid_type = bytes;
    invalid_type[5] = 0xFF;

    Cell type_sentinel{};
    type_sentinel.header.circuit_id = 6666;

    const CellParseResult invalid_type_result =
        deserialize_cell(
            invalid_type,
            type_sentinel
        );

    assert(!invalid_type_result.success());
    assert(
        invalid_type_result.error ==
        CellParseError::invalid_header
    );
    assert(invalid_type_result.bytes_consumed == 0);
    assert(type_sentinel.header.circuit_id == 6666);

    std::cout << "Unknown message type rejection passed\n";

    // 8. Header declares a payload larger than the
    // protocol maximum: 65537 = 0x00010001.
    SerializedCell oversized_declared = bytes;

    oversized_declared[24] = 0x00;
    oversized_declared[25] = 0x01;
    oversized_declared[26] = 0x00;
    oversized_declared[27] = 0x01;

    Cell oversized_sentinel{};
    oversized_sentinel.header.circuit_id = 5555;

    const CellParseResult oversized_declared_result =
        deserialize_cell(
            oversized_declared,
            oversized_sentinel
        );

    assert(!oversized_declared_result.success());
    assert(
        oversized_declared_result.error ==
        CellParseError::invalid_header
    );
    assert(oversized_declared_result.bytes_consumed == 0);
    assert(oversized_sentinel.header.circuit_id == 5555);

    std::cout << "Oversized declared payload rejection passed\n";

    std::cout << "All cell parser tests passed\n";

    return 0;
}
