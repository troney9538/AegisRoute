#include <aegis/protocol/constants.hpp>
#include <aegis/protocol/cell_serialization.hpp>
#include <aegis/protocol/circuit_extension.hpp>
#include <aegis/protocol/serialization.hpp>

#include <algorithm>
#include <array>
#include <stdexcept>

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

    {
        using namespace aegis::protocol;

        struct BoundaryCase {
            std::uint32_t length;
            bool valid;
        };
        constexpr BoundaryCase boundaries[] = {
            {91, false},
            {92, true},
            {4585, true}, // Signed reply with cell framing and one onion layer.
            {8192, true},
            {8193, true},
            {65535, true},
            {65536, true},
            {65537, false},
        };
        constexpr MessageType extension_types[] = {
            MessageType::circuit_extend,
            MessageType::circuit_extended,
        };

        for (const auto type : extension_types) {
            for (const auto& boundary : boundaries) {
                CellHeader header{};
                header.magic_value = magic;
                header.protocol_version = hybrid_protocol_version;
                header.message_type = type;
                header.payload_length = boundary.length;
                if (validate_header(header).valid() != boundary.valid) {
                    std::cerr << "Failed hybrid extension boundary at "
                              << boundary.length << " bytes\n";
                    return 1;
                }
            }
        }
    }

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


    // Native wire framing tests remain active even when
    // the build defines NDEBUG.
    {
        unsigned passed = 0;

        const auto require = [&](bool condition,
                                 const char* description) {
            if (!condition) {
                throw std::runtime_error(description);
            }

            ++passed;
            std::cout << "PASS: " << description << '\n';
        };

        Cell native{};
        native.header.protocol_version =
            hybrid_protocol_version;
        native.header.message_type =
            MessageType::circuit_create;
        native.header.circuit_id = 100;
        native.header.sequence_number = 1;

        constexpr std::array<std::uint8_t, 5> admission{
            'A', 'G', 'N', 'A', 1
        };

        constexpr std::array<std::uint8_t, 5> terminal{
            'A', 'G', 'T', 'A', 1
        };

        native.payload.resize(16384, 0x42);

        std::copy(
            admission.begin(), admission.end(),
            native.payload.begin());

        auto wire = serialize_cell(native);

        require(wire.success(),
            "Native intermediate CREATE serializes");

        Cell decoded{};

        require(
            deserialize_cell(wire.bytes, decoded).success() &&
            decoded.payload == native.payload,
            "Native intermediate CREATE round trip");

        std::copy(
            terminal.begin(), terminal.end(),
            native.payload.begin());

        wire = serialize_cell(native);

        require(wire.success(),
            "Native terminal CREATE serializes");

        require(
            deserialize_cell(wire.bytes, decoded).success() &&
            decoded.payload == native.payload,
            "Native terminal CREATE round trip");

        auto corrupted = wire.bytes;
        corrupted[header_size] ^= 0xFF;

        require(
            !deserialize_cell(corrupted, decoded).success(),
            "Unknown native CREATE marker rejected on receive");

        native.payload[0] ^= 0xFF;

        require(
            !serialize_cell(native).success(),
            "Unknown native CREATE marker rejected on send");

        native.payload.assign(1216, 0x42);

        require(
            serialize_cell(native).success(),
            "Legacy hybrid CREATE preserved");

        native.payload.resize(1217);

        require(
            !serialize_cell(native).success(),
            "Malformed short CREATE rejected");

        native.payload.resize(max_payload_size, 0x42);

        std::copy(
            admission.begin(), admission.end(),
            native.payload.begin());

        require(
            serialize_cell(native).success(),
            "Native CREATE framing maximum accepted");

        native.payload.resize(max_payload_size + 1U);

        require(
            !serialize_cell(native).success(),
            "Oversized native CREATE rejected");

        native.payload.resize(16384);

        HybridExtensionEnvelope envelope{
            "relay-B", native
        };

        SerializedCircuitExtension extension{};

        require(
            serialize_hybrid_extension(
                envelope,
                HybridExtensionKind::request,
                extension),
            "Large native CREATE extension serializes");

        HybridExtensionEnvelope recovered{};

        require(
            deserialize_hybrid_extension(
                extension,
                HybridExtensionKind::request,
                recovered) &&
            recovered.handshake.payload == native.payload,
            "Large native CREATE extension round trip");

        auto trailing = extension;
        trailing.push_back(0x00);

        require(
            !deserialize_hybrid_extension(
                trailing,
                HybridExtensionKind::request,
                recovered),
            "Trailing extension bytes rejected");

        auto truncated = extension;
        truncated.pop_back();

        require(
            !deserialize_hybrid_extension(
                truncated,
                HybridExtensionKind::request,
                recovered),
            "Truncated extension rejected");

        GrantedExtensionRequest granted{};
        granted.extension = envelope;
        granted.signed_grant.assign(4096, 0x31);

        require(
            serialize_granted_extension_request(
                granted, extension),
            "Large granted native extension serializes");

        GrantedExtensionRequest recovered_grant{};

        require(
            deserialize_granted_extension_request(
                extension, recovered_grant) &&
            recovered_grant.signed_grant ==
                granted.signed_grant &&
            recovered_grant.extension.handshake.payload ==
                native.payload,
            "Large granted native extension round trip");

        extension.push_back(0x00);

        require(
            !deserialize_granted_extension_request(
                extension, recovered_grant),
            "Trailing granted extension bytes rejected");

        Cell wrapped{};
        wrapped.header = native.header;
        wrapped.header.message_type =
            MessageType::circuit_extend;
        wrapped.payload.resize(32768, 0x41);

        require(
            serialize_cell(wrapped).success(),
            "Large encrypted extension framing accepted");

        wrapped.payload.resize(max_payload_size + 1U);

        require(
            !serialize_cell(wrapped).success(),
            "Oversized encrypted extension rejected");

        wrapped.payload.resize(91);

        require(
            !serialize_cell(wrapped).success(),
            "Undersized encrypted extension rejected");

        std::cout
            << "Native wire framing assertions: "
            << passed << "/20\n";

        require(passed == 20,
            "All native framing assertions executed");
    }

    std::cout << "Validation test passed\n";

    return 0;
}
