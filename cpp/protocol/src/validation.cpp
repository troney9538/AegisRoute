#include <aegis/protocol/validation.hpp>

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
