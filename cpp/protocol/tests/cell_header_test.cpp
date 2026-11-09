#include <aegis/protocol/cell_header.hpp>

#include <cassert>
#include <iostream>

int main()
{
    using namespace aegis::protocol;

    CellHeader header{};

    assert(header.magic_value == magic);
    assert(header.protocol_version == version);
    assert(header.message_type == MessageType::invalid);
    assert(header.flags == 0);
    assert(header.circuit_id == 0);
    assert(header.sequence_number == 0);
    assert(header.payload_length == 0);

    header.message_type = MessageType::relay_data;
    header.circuit_id = 42;
    header.sequence_number = 1;
    header.payload_length = 128;

    assert(header.message_type == MessageType::relay_data);
    assert(header.circuit_id == 42);
    assert(header.sequence_number == 1);
    assert(header.payload_length == 128);

    std::cout << "CellHeader test passed\n";

    return 0;
}
