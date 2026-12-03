#include <aegis/protocol/cell_serialization.hpp>
#include <aegis/protocol/constants.hpp>
#include <aegis/protocol/validation.hpp>

#include <cstdlib>
#include <iostream>
#include <string_view>

using namespace aegis::protocol;

namespace {

unsigned assertions = 0;

void require(bool condition, std::string_view message)
{
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        std::exit(EXIT_FAILURE);
    }

    ++assertions;
    std::cout << "PASS: " << message << '\n';
}

} // namespace

int main()
{
    Cell cell{};

    cell.header.protocol_version = hybrid_protocol_version;
    cell.header.message_type = MessageType::relay_data;
    cell.header.circuit_id = 42003;
    cell.header.sequence_number = 1;

    const auto accepts = [&](std::size_t size) {
        cell.header.payload_length =
            static_cast<std::uint32_t>(size);
        return validate_header(cell.header).valid();
    };

    require(!accepts(0), "Empty hybrid data rejected");
    require(!accepts(1), "One-byte payload rejected");
    require(!accepts(31), "Incomplete onion header rejected");
    require(!accepts(32), "Empty onion ciphertext rejected");
    require(accepts(33), "Minimum hybrid data accepted");
    require(accepts(4096), "4096-byte data framing accepted");
    require(accepts(max_payload_size),
            "Maximum hybrid data framing accepted");
    require(!accepts(max_payload_size + 1U),
            "Oversized hybrid data rejected");

    cell.payload.assign(33, 0x5a);

    auto wire = serialize_cell(cell);

    require(wire.success(), "Hybrid data cell serialized");
    require(wire.bytes.size() == header_size + 33U,
            "Serialized cell size correct");

    Cell decoded{};

    require(deserialize_cell(wire.bytes, decoded).success(),
            "Hybrid data cell decoded");

    require(decoded.header.protocol_version ==
                hybrid_protocol_version,
            "Hybrid protocol version preserved");

    require(decoded.header.message_type ==
                MessageType::relay_data,
            "Data message type preserved");

    require(decoded.header.circuit_id ==
                cell.header.circuit_id,
            "Circuit identifier preserved");

    require(decoded.header.sequence_number ==
                cell.header.sequence_number,
            "Sequence number preserved");

    require(decoded.payload == cell.payload,
            "Opaque encrypted payload preserved");

    wire.bytes.pop_back();

    require(!deserialize_cell(wire.bytes, decoded).success(),
            "Truncated data cell rejected");

    cell.payload.resize(32);

    require(!serialize_cell(cell).success(),
            "Empty ciphertext serialization rejected");

    cell.payload.resize(max_payload_size);

    wire = serialize_cell(cell);

    require(wire.success(),
            "Maximum data cell serialized");

    require(deserialize_cell(wire.bytes, decoded).success(),
            "Maximum data cell decoded");

    require(decoded.payload == cell.payload,
            "Maximum payload preserved");

    cell.payload.resize(max_payload_size + 1U);

    require(!serialize_cell(cell).success(),
            "Oversized data serialization rejected");

    cell.header.message_type = MessageType::heartbeat;
    cell.header.payload_length = 33;

    require(!validate_header(cell.header).valid(),
            "Unsupported hybrid heartbeat remains rejected");

    cell.header.message_type = MessageType::circuit_destroy;

    require(!accepts(0),
            "Empty retirement rejected");

    require(!accepts(31),
            "Truncated retirement MAC rejected");

    require(accepts(32),
            "Exact retirement MAC framing accepted");

    require(!accepts(33),
            "Oversized retirement MAC rejected");

    require(!accepts(max_payload_size),
            "Data-sized retirement rejected");

    cell.payload.assign(32, 0x7b);

    wire = serialize_cell(cell);

    require(wire.success(),
            "Hybrid retirement serialized");

    require(wire.bytes.size() == header_size + 32U,
            "Retirement wire size correct");

    require(deserialize_cell(wire.bytes, decoded).success(),
            "Hybrid retirement decoded");

    require(decoded.header.message_type ==
                MessageType::circuit_destroy,
            "Retirement message type preserved");

    require(decoded.payload == cell.payload,
            "Retirement MAC bytes preserved");

    wire.bytes.pop_back();

    require(!deserialize_cell(wire.bytes, decoded).success(),
            "Truncated retirement wire rejected");

    cell.payload.resize(33);

    require(!serialize_cell(cell).success(),
            "Oversized retirement serialization rejected");

    cell.header.protocol_version = version;
    cell.header.message_type = MessageType::relay_data;

    require(accepts(1), "Legacy data compatibility preserved");

    cell.header.protocol_version = 255;

    require(!accepts(33), "Unknown protocol version rejected");

    std::cout << "Assertions passed: "
              << assertions << '\n';

    return EXIT_SUCCESS;
}
