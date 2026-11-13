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
