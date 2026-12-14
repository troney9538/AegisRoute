#include <aegis/protocol/circuit_create_v2.hpp>
#include <aegis/protocol/circuit_extension.hpp>

#include <cstddef>
#include <cstdint>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

namespace {

bool expect(bool condition, std::string_view description)
{
    if (!condition) {
        std::cerr << "FAIL: " << description << '\n';
        return false;
    }

    std::cout << "PASS: " << description << '\n';
    return true;
}

} // namespace

int main()
{

    {
        using namespace aegis::protocol;
        GrantedExtensionRequest sent{};
        sent.extension.relay_id = "B1";
        auto& handshake = sent.extension.handshake;
        handshake.header.protocol_version = hybrid_protocol_version;
        handshake.header.message_type = MessageType::circuit_create;
        handshake.header.circuit_id = 73101;
        handshake.header.sequence_number = 1;
        handshake.payload.assign(circuit_create_v2_payload_size, 0x5a);
        sent.signed_grant.assign(3500, 0x39);

        SerializedCircuitExtension wire, legacy;
        GrantedExtensionRequest received{};
        if (!serialize_granted_extension_request(sent, wire) ||
            !deserialize_granted_extension_request(wire, received) ||
            received.signed_grant != sent.signed_grant ||
            received.extension.relay_id != "B1" ||
            received.extension.handshake.payload != handshake.payload ||
            !serialize_hybrid_extension(
                sent.extension, HybridExtensionKind::request, legacy) ||
            deserialize_granted_extension_request(legacy, received)) {
            std::cerr << "Granted extension round trip or format separation failed\n";
            return 1;
        }

        wire.pop_back();
        if (deserialize_granted_extension_request(wire, received) ||
            received.signed_grant != sent.signed_grant) {
            std::cerr << "Truncated granted extension accepted or changed output\n";
            return 1;
        }

        sent.signed_grant.resize(max_granted_extension_grant_size + 1);
        if (serialize_granted_extension_request(sent, wire)) {
            std::cerr << "Oversized extension grant accepted\n";
            return 1;
        }
    }


    {
        using namespace aegis::protocol;
        HybridExtensionEnvelope sent{};
        sent.relay_id = "B1";
        sent.handshake.header.protocol_version = hybrid_protocol_version;
        sent.handshake.header.circuit_id = 41;
        sent.handshake.header.sequence_number = 9;
        sent.handshake.header.message_type = MessageType::circuit_confirm;
        sent.handshake.payload.assign(32, 0x5a);

        SerializedCircuitExtension wire;
        HybridExtensionEnvelope received{};
        if (!serialize_hybrid_extension(sent, HybridExtensionKind::request, wire) ||
            !deserialize_hybrid_extension(wire, HybridExtensionKind::request, received) ||
            received.relay_id != sent.relay_id ||
            received.handshake.header.circuit_id != 41 ||
            received.handshake.header.sequence_number != 9 ||
            received.handshake.payload != sent.handshake.payload ||
            deserialize_hybrid_extension(wire, HybridExtensionKind::reply, received)) {
            std::cerr << "Hybrid extension request round trip or direction check failed\n";
            return 1;
        }

        sent.handshake.header.message_type = MessageType::circuit_confirmed;
        if (!serialize_hybrid_extension(sent, HybridExtensionKind::reply, wire) ||
            !deserialize_hybrid_extension(wire, HybridExtensionKind::reply, received)) {
            std::cerr << "Hybrid extension reply round trip failed\n";
            return 1;
        }

        wire[1] = '/';
        if (deserialize_hybrid_extension(wire, HybridExtensionKind::reply, received) ||
            received.relay_id != "B1") {
            std::cerr << "Hybrid extension accepted an invalid ID or changed the output\n";
            return 1;
        }
    }

    using namespace aegis::protocol;

    bool passed{true};

    CircuitExtendPayload extend{};
    extend.relay_id = "B2";

    for (std::size_t i = 0;
         i < extend.client_public_key.size(); ++i) {
        extend.client_public_key[i] =
            static_cast<std::uint8_t>(i + 1U);
    }

    SerializedCircuitExtension bytes{};

    passed &= expect(
        serialize_circuit_extend(extend, bytes),
        "CIRCUIT_EXTEND serialization"
    );

    passed &= expect(
        bytes.size() == 35U,
        "CIRCUIT_EXTEND exact payload size"
    );

    passed &= expect(
        bytes.size() >= 3U &&
        bytes[0] == 2U &&
        bytes[1] == 'B' &&
        bytes[2] == '2',
        "CIRCUIT_EXTEND relay identifier encoding"
    );

    CircuitExtendPayload decoded{};

    passed &= expect(
        deserialize_circuit_extend(bytes, decoded),
        "CIRCUIT_EXTEND deserialization"
    );

    passed &= expect(
        decoded.relay_id == extend.relay_id &&
        decoded.client_public_key ==
            extend.client_public_key,
        "CIRCUIT_EXTEND round trip"
    );

    CircuitExtendedPayload extended{};
    extended.relay_id = "B2";
    extended.relay_public_key.fill(0xAB);

    SerializedCircuitExtension response{};

    passed &= expect(
        serialize_circuit_extended(extended, response),
        "CIRCUIT_EXTENDED serialization"
    );

    CircuitExtendedPayload decoded_response{};

    passed &= expect(
        deserialize_circuit_extended(
            response, decoded_response
        ),
        "CIRCUIT_EXTENDED deserialization"
    );

    passed &= expect(
        decoded_response.relay_id ==
            extended.relay_id &&
        decoded_response.relay_public_key ==
            extended.relay_public_key,
        "CIRCUIT_EXTENDED round trip"
    );

    // Invalid relay identifiers must fail closed.
    for (const std::string& invalid_id : {
             std::string{},
             std::string{"B 2"},
             std::string{"B/2"},
             std::string(33, 'X')
         }) {
        CircuitExtendPayload invalid = extend;
        invalid.relay_id = invalid_id;

        SerializedCircuitExtension preserved{0xAA};

        passed &= expect(
            !serialize_circuit_extend(
                invalid, preserved
            ) &&
            preserved ==
                SerializedCircuitExtension{0xAA},
            "Invalid relay ID rejected without output change"
        );
    }

    // The maximum permitted relay ID length must work.
    CircuitExtendPayload maximum_id = extend;
    maximum_id.relay_id =
        std::string(max_extension_relay_id_size, 'R');

    SerializedCircuitExtension maximum_bytes{};

    CircuitExtendPayload maximum_decoded{};

    passed &= expect(
        serialize_circuit_extend(
            maximum_id, maximum_bytes
        ) &&
        maximum_bytes.size() ==
            1U + max_extension_relay_id_size +
            circuit_handshake_public_key_size &&
        deserialize_circuit_extend(
            maximum_bytes, maximum_decoded
        ) &&
        maximum_decoded.relay_id ==
            maximum_id.relay_id &&
        maximum_decoded.client_public_key ==
            maximum_id.client_public_key,
        "Maximum-length relay ID round trip"
    );

    // Failed parsing must preserve the caller's output.
    CircuitExtendPayload preserved = extend;

    auto check_invalid =
        [&](const std::vector<std::uint8_t>& input,
            std::string_view description) {
            const bool rejected =
                !deserialize_circuit_extend(
                    input, preserved
                );

            passed &= expect(
                rejected &&
                preserved.relay_id ==
                    extend.relay_id &&
                preserved.client_public_key ==
                    extend.client_public_key,
                description
            );
        };

    auto truncated = bytes;
    truncated.pop_back();

    check_invalid(
        truncated,
        "Truncated payload rejected"
    );

    auto oversized = bytes;
    oversized.push_back(0xFF);

    check_invalid(
        oversized,
        "Trailing bytes rejected"
    );

    auto zero_length = bytes;
    zero_length[0] = 0;

    check_invalid(
        zero_length,
        "Zero-length relay ID rejected"
    );

    auto excessive_length = bytes;
    excessive_length[0] = 33;

    check_invalid(
        excessive_length,
        "Oversized relay ID rejected"
    );

    auto invalid_character = bytes;
    invalid_character[1] = '/';

    check_invalid(
        invalid_character,
        "Invalid relay ID character rejected"
    );

    // Verify response parser failure also preserves output.
    auto bad_response = response;
    bad_response.pop_back();

    CircuitExtendedPayload preserved_response = extended;

    passed &= expect(
        !deserialize_circuit_extended(
            bad_response, preserved_response
        ) &&
        preserved_response.relay_id ==
            extended.relay_id &&
        preserved_response.relay_public_key ==
            extended.relay_public_key,
        "Malformed CIRCUIT_EXTENDED preserves output"
    );

    // Response parsing must reject trailing bytes.
    auto trailing_response = response;
    trailing_response.push_back(0xFF);

    passed &= expect(
        !deserialize_circuit_extended(
            trailing_response, preserved_response
        ) &&
        preserved_response.relay_id ==
            extended.relay_id &&
        preserved_response.relay_public_key ==
            extended.relay_public_key,
        "CIRCUIT_EXTENDED trailing bytes rejected"
    );

    // Response parsing must reject malformed relay IDs.
    auto invalid_response_id = response;
    invalid_response_id[1] = '/';

    passed &= expect(
        !deserialize_circuit_extended(
            invalid_response_id, preserved_response
        ) &&
        preserved_response.relay_id ==
            extended.relay_id &&
        preserved_response.relay_public_key ==
            extended.relay_public_key,
        "CIRCUIT_EXTENDED invalid relay ID rejected"
    );

    if (!passed) {
        std::cerr
            << "Circuit extension tests: FAILED\n";
        return 1;
    }

    std::cout
        << "Circuit extension tests: PASS\n";

    return 0;
}
