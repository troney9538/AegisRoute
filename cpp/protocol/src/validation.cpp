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

    case MessageType::circuit_retire:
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
            if (header.payload_length > max_payload_size) {
                return {ValidationError::payload_too_large};
            }

            // Header validation only establishes framing.
            // The admission codec and relay independently
            // authenticate the complete native envelope.
            return {
                header.payload_length ==
                    circuit_create_v2_payload_size ||
                header.payload_length >=
                    min_native_create_payload_size
                    ? ValidationError::none
                    : ValidationError::invalid_payload_length
            };
        case MessageType::circuit_created:
            expected_length = circuit_created_v2_payload_size;
            break;
        case MessageType::circuit_confirm:
        case MessageType::circuit_confirmed:
            expected_length = 32;
            break;
        case MessageType::circuit_destroy: {
            constexpr std::size_t retirement_mac_size = 32U;

            return {
                header.payload_length == retirement_mac_size
                    ? ValidationError::none
                    : ValidationError::invalid_payload_length
            };
        }

        case MessageType::circuit_retire: {
            constexpr std::size_t minimum =
                12U + 16U + 4U + 6U +
                header_size + 32U;

            if (header.payload_length > max_payload_size)
                return {ValidationError::payload_too_large};

            return {
                header.flags == 0 &&
                header.circuit_id != 0 &&
                header.sequence_number != 0 &&
                header.payload_length >= minimum
                    ? ValidationError::none
                    : ValidationError::invalid_payload_length
            };
        }
        case MessageType::relay_data: {
            // Serialized authenticated onion layer:
            // 12-byte nonce, 16-byte tag, 4-byte length,
            // and at least one byte of ciphertext.
            //
            // Framing validation does not authenticate data.
            // AEAD and circuit authorization remain mandatory
            // in the receiving relay.
            constexpr std::size_t min_data_payload =
                12U + 16U + 4U + 1U;

            if (header.payload_length > max_payload_size) {
                return {ValidationError::payload_too_large};
            }

            return {
                header.payload_length >= min_data_payload
                    ? ValidationError::none
                    : ValidationError::invalid_payload_length
            };
        }
        case MessageType::circuit_extend:
        case MessageType::circuit_extended: {
            // The smallest wrapped handshake cell contains a 32-byte
            // confirmation. Its onion layer adds a 12-byte nonce,
            // a 16-byte tag, and a 4-byte length field.
            constexpr std::size_t min_extension_payload =
                header_size + 32 + 12 + 16 + 4;
            constexpr std::size_t max_extension_payload =
                max_native_extension_payload_size;
            if (header.payload_length > max_extension_payload) {
                return {ValidationError::payload_too_large};
            }
            return {header.payload_length >= min_extension_payload
                ? ValidationError::none
                : ValidationError::invalid_payload_length};
        }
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
