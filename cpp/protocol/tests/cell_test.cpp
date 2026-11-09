#include <aegis/protocol/cell.hpp>
#include <aegis/protocol/message_type.hpp>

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

    Cell cell{};

    cell.header.message_type = MessageType::relay_data;
    cell.header.circuit_id = 42;
    cell.header.sequence_number = 1;

    cell.payload.assign(
        test_message.begin(),
        test_message.end()
    );

    cell.header.payload_length =
        static_cast<std::uint32_t>(cell.payload.size());

    assert(cell.header.message_type == MessageType::relay_data);
    assert(cell.header.circuit_id == 42);
    assert(cell.header.sequence_number == 1);
    assert(cell.header.payload_length == test_message.size());
    assert(cell.payload.size() == test_message.size());

    const std::string_view recovered_message{
        reinterpret_cast<const char*>(cell.payload.data()),
        cell.payload.size()
    };

    assert(recovered_message == test_message);

    std::cout
        << "Cell payload: "
        << recovered_message
        << '\n';

    std::cout << "Cell test passed\n";

    return 0;
}
