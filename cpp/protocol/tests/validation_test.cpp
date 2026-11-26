#include <aegis/protocol/constants.hpp>

// Protocol versions remain distinct during migration.
static_assert(aegis::protocol::version == 1);
static_assert(aegis::protocol::hybrid_protocol_version == 2);
static_assert(aegis::protocol::version != aegis::protocol::hybrid_protocol_version);
#include <aegis/protocol/message_type.hpp>
#include <aegis/protocol/validation.hpp>

#include <cassert>
#include <cstdint>
#include <iostream>

int main()
{
    using namespace aegis::protocol;

    // A normal relay-data header should be accepted.
    CellHeader valid_header{};
    valid_header.message_type = MessageType::relay_data;
    valid_header.circuit_id = 42;
    valid_header.sequence_number = 1;
    valid_header.payload_length = 128;

    const auto valid_result =
        validate_header(valid_header);

    assert(valid_result.valid());
    assert(valid_result.error == ValidationError::none);

    // Circuit-extension messages must be accepted.
    CellHeader extend_header = valid_header;
    extend_header.message_type = MessageType::circuit_extend;

    const auto extend_result =
        validate_header(extend_header);

    assert(extend_result.valid());
    assert(extend_result.error == ValidationError::none);

    CellHeader extended_header = valid_header;
    extended_header.message_type = MessageType::circuit_extended;

    const auto extended_result =
        validate_header(extended_header);

    assert(extended_result.valid());
    assert(extended_result.error == ValidationError::none);

    // Incorrect protocol magic must be rejected.
    CellHeader bad_magic = valid_header;
    bad_magic.magic_value = 0xDEADBEEFU;

    const auto bad_magic_result =
        validate_header(bad_magic);

    assert(!bad_magic_result.valid());
    assert(
        bad_magic_result.error ==
        ValidationError::invalid_magic
    );

    // Unsupported protocol versions must be rejected.
    CellHeader bad_version = valid_header;
    bad_version.protocol_version = 0;

    const auto bad_version_result =
        validate_header(bad_version);

    assert(!bad_version_result.valid());
    assert(
        bad_version_result.error ==
        ValidationError::unsupported_version
    );

    CellHeader hybrid = valid_header;
    hybrid.protocol_version = hybrid_protocol_version;
    const auto check_hybrid_length = [&](MessageType type, std::uint32_t length) {
        hybrid.message_type = type;
        hybrid.payload_length = length;
        assert(validate_header(hybrid).valid());

        hybrid.payload_length = length - 1;
        assert(validate_header(hybrid).error == ValidationError::invalid_payload_length);
        hybrid.payload_length = length + 1;
        assert(validate_header(hybrid).error == ValidationError::invalid_payload_length);
    };

    check_hybrid_length(MessageType::circuit_create, 1216);
    check_hybrid_length(MessageType::circuit_created, 4525);
    check_hybrid_length(MessageType::circuit_confirm, 32);
    check_hybrid_length(MessageType::circuit_confirmed, 32);

    hybrid.protocol_version = version;
    hybrid.payload_length = 32;
    assert(validate_header(hybrid).error == ValidationError::invalid_message_type);

    // The explicitly invalid message type must be rejected.
    CellHeader invalid_type = valid_header;
    invalid_type.message_type = MessageType::invalid;

    const auto invalid_type_result =
        validate_header(invalid_type);

    assert(!invalid_type_result.valid());
    assert(
        invalid_type_result.error ==
        ValidationError::invalid_message_type
    );

    // Unknown wire values must also fail closed.
    CellHeader unknown_type = valid_header;
    unknown_type.message_type =
        static_cast<MessageType>(0xFFU);

    const auto unknown_type_result =
        validate_header(unknown_type);

    assert(!unknown_type_result.valid());
    assert(
        unknown_type_result.error ==
        ValidationError::invalid_message_type
    );

    // Maximum payload size is permitted.
    CellHeader max_payload = valid_header;
    max_payload.payload_length = max_payload_size;

    const auto max_payload_result =
        validate_header(max_payload);

    assert(max_payload_result.valid());

    // Anything larger than the protocol maximum is rejected.
    CellHeader oversized_payload = valid_header;
    oversized_payload.payload_length =
        max_payload_size + 1U;

    const auto oversized_result =
        validate_header(oversized_payload);

    assert(!oversized_result.valid());
    assert(
        oversized_result.error ==
        ValidationError::payload_too_large
    );

    std::cout << "Validation test passed\n";

    return 0;
}
