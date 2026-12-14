#include <aegis/protocol/cell_serialization.hpp>

#include <aegis/protocol/constants.hpp>
#include <aegis/protocol/circuit_create_v2.hpp>

#include <algorithm>
#include <array>
#include <aegis/protocol/serialization.hpp>
#include <aegis/protocol/validation.hpp>

#include <cstddef>
#include <utility>

namespace aegis::protocol {

namespace {

// This is a framing discriminator, not authentication.
// Full canonical decoding and signature verification
// remain the responsibility of the native admission path.
[[nodiscard]] bool valid_create_framing(
    const CellHeader& header,
    std::span<const std::uint8_t> payload)
{
    if (header.protocol_version != hybrid_protocol_version ||
        header.message_type != MessageType::circuit_create) {
        return true;
    }

    if (payload.size() == circuit_create_v2_payload_size) {
        return true;
    }

    constexpr std::array<std::uint8_t, 5> intermediate{
        'A', 'G', 'N', 'A', 1
    };

    constexpr std::array<std::uint8_t, 5> terminal{
        'A', 'G', 'T', 'A', 1
    };

    // Native session admission wraps either inner admission format.
    // Framing recognition grants no authentication or circuit admission.
    constexpr std::array<std::uint8_t, 5> session{
        'A', 'G', 'S', 'A', 1
    };

    if (payload.size() < min_native_create_payload_size ||
        payload.size() > max_payload_size) {
        return false;
    }

    return std::equal(
               intermediate.begin(), intermediate.end(),
               payload.begin()) ||
           std::equal(
               terminal.begin(), terminal.end(),
               payload.begin()) ||
           std::equal(
               session.begin(), session.end(),
               payload.begin());
}

} // namespace

CellSerializeResult serialize_cell(const Cell& cell)
{
    if (cell.payload.size() > max_payload_size) {
        return {
            CellSerializeError::payload_too_large,
            {}
        };
    }

    CellHeader header = cell.header;

    header.payload_length =
        static_cast<std::uint32_t>(cell.payload.size());

    if (!validate_header(header).valid() ||
        !valid_create_framing(header, cell.payload)) {
        return {
            CellSerializeError::invalid_header,
            {}
        };
    }

    const SerializedHeader serialized_header =
        serialize_header(header);

    SerializedCell bytes{};
    bytes.reserve(header_size + cell.payload.size());

    bytes.insert(
        bytes.end(),
        serialized_header.begin(),
        serialized_header.end()
    );

    bytes.insert(
        bytes.end(),
        cell.payload.begin(),
        cell.payload.end()
    );

    return {
        CellSerializeError::none,
        std::move(bytes)
    };
}

CellParseResult deserialize_cell(
    std::span<const std::uint8_t> bytes,
    Cell& cell)
{
    if (bytes.size() < header_size) {
        return {
            CellParseError::incomplete_header,
            0
        };
    }

    CellHeader decoded_header{};

    const auto header_bytes =
        bytes.first(header_size);

    if (!deserialize_header(
            header_bytes,
            decoded_header)) {
        return {
            CellParseError::invalid_header,
            0
        };
    }

    const ValidationResult validation =
        validate_header(decoded_header);

    if (!validation.valid()) {
        return {
            CellParseError::invalid_header,
            0
        };
    }

    const std::size_t total_size =
        header_size +
        static_cast<std::size_t>(
            decoded_header.payload_length
        );

    if (bytes.size() < total_size) {
        return {
            CellParseError::incomplete_payload,
            0
        };
    }

    Cell decoded_cell{};

    decoded_cell.header = decoded_header;

    const auto payload_bytes =
        bytes.subspan(
            header_size,
            decoded_header.payload_length
        );

    if (!valid_create_framing(
            decoded_header, payload_bytes)) {
        return {
            CellParseError::invalid_header,
            0
        };
    }

    decoded_cell.payload.assign(
        payload_bytes.begin(),
        payload_bytes.end()
    );

    cell = std::move(decoded_cell);

    return {
        CellParseError::none,
        total_size
    };
}

} // namespace aegis::protocol
