#include <aegis/protocol/validation.hpp>

#include <aegis/protocol/circuit_create_v2.hpp>
#include <aegis/protocol/circuit_created_v2.hpp>
#include <aegis/protocol/constants.hpp>
#include <aegis/protocol/message_type.hpp>

namespace aegis::protocol {

namespace {

[[nodiscard]]
constexpr bool is_valid_message_type(
    MessageType type) noexcept
{
    switch (type) {
    case MessageType::circuit_create:
    case MessageType::circuit_created:
    case MessageType::relay_data:
    case MessageType::circuit_destroy:
    case MessageType::heartbeat:
    case MessageType::error:
    case MessageType::circuit_extend:
    case MessageType::circuit_extended:
        return true;

    case MessageType::circuit_confirm:
    case MessageType::circuit_confirmed:
    case MessageType::invalid:
        return false;
    }

    return false;
}

} // namespace

ValidationResult validate_header(const CellHeader& header)
{
    if (header.magic_value != magic) {
        return {ValidationError::invalid_magic};
    }

    if (header.protocol_version == hybrid_protocol_version) {
        std::size_t expected_length{};
        switch (header.message_type) {
        case MessageType::circuit_create:
            expected_length = circuit_create_v2_payload_size;
            break;
        case MessageType::circuit_created:
            expected_length = circuit_created_v2_payload_size;
            break;
        case MessageType::circuit_confirm:
        case MessageType::circuit_confirmed:
            expected_length = 32;
            break;
        default:
            return {ValidationError::invalid_message_type};
        }

        return {header.payload_length == expected_length
            ? ValidationError::none
            : ValidationError::invalid_payload_length};
    }

    if (header.protocol_version != version) {
        return {ValidationError::unsupported_version};
    }

    if (!is_valid_message_type(header.message_type)) {
        return {ValidationError::invalid_message_type};
    }

    if (header.payload_length > max_payload_size) {
        return {ValidationError::payload_too_large};
    }

    return {ValidationError::none};
}

} // namespace aegis::protocol
