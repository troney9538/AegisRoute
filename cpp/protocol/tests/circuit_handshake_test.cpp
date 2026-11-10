#include <aegis/protocol/circuit_handshake.hpp>

#include <cstdint>
#include <iostream>
#include <string_view>
#include <vector>

namespace {

[[nodiscard]]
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

    bool all_passed{true};

    CircuitCreatePayload create{};

    for (std::size_t index = 0;
         index < create.client_public_key.size();
         ++index) {
        create.client_public_key[index] =
            static_cast<std::uint8_t>(index + 1U);
    }

    const auto serialized_create =
        serialize_circuit_create(create);

    all_passed &=
        expect(
            serialized_create.size() ==
                circuit_handshake_public_key_size,
            "CIRCUIT_CREATE serializes to exactly 32 bytes"
        );

    all_passed &=
        expect(
            serialized_create == create.client_public_key,
            "CIRCUIT_CREATE wire payload matches client public key"
        );

    CircuitCreatePayload decoded_create{};

    const bool create_parse_success =
        deserialize_circuit_create(
            serialized_create,
            decoded_create
        );

    all_passed &=
        expect(
            create_parse_success,
            "valid CIRCUIT_CREATE payload parses"
        );

    all_passed &=
        expect(
            decoded_create.client_public_key ==
                create.client_public_key,
            "parsed client public key matches original"
        );

    CircuitCreatedPayload created{};

    for (std::size_t index = 0;
         index < created.relay_public_key.size();
         ++index) {
        created.relay_public_key[index] =
            static_cast<std::uint8_t>(0x80U + index);
    }

    const auto serialized_created =
        serialize_circuit_created(created);

    all_passed &=
        expect(
            serialized_created.size() ==
                circuit_handshake_public_key_size,
            "CIRCUIT_CREATED serializes to exactly 32 bytes"
        );

    all_passed &=
        expect(
            serialized_created == created.relay_public_key,
            "CIRCUIT_CREATED wire payload matches relay public key"
        );

    CircuitCreatedPayload decoded_created{};

    const bool created_parse_success =
        deserialize_circuit_created(
            serialized_created,
            decoded_created
        );

    all_passed &=
        expect(
            created_parse_success,
            "valid CIRCUIT_CREATED payload parses"
        );

    all_passed &=
        expect(
            decoded_created.relay_public_key ==
                created.relay_public_key,
            "parsed relay public key matches original"
        );

    /*
     * Fail-closed parsing tests.
     */

    std::vector<std::uint8_t> short_payload(
        circuit_handshake_public_key_size - 1U,
        0x11
    );

    CircuitCreatePayload preserved_create{};
    preserved_create.client_public_key.fill(0xaa);

    const auto original_preserved_create =
        preserved_create.client_public_key;

    const bool short_accepted =
        deserialize_circuit_create(
            short_payload,
            preserved_create
        );

    all_passed &=
        expect(
            !short_accepted,
            "31-byte CIRCUIT_CREATE payload is rejected"
        );

    all_passed &=
        expect(
            preserved_create.client_public_key ==
                original_preserved_create,
            "failed CIRCUIT_CREATE parse preserves caller output"
        );

    std::vector<std::uint8_t> long_payload(
        circuit_handshake_public_key_size + 1U,
        0x22
    );

    const bool long_accepted =
        deserialize_circuit_create(
            long_payload,
            preserved_create
        );

    all_passed &=
        expect(
            !long_accepted,
            "33-byte CIRCUIT_CREATE payload is rejected"
        );

    CircuitCreatedPayload preserved_created{};
    preserved_created.relay_public_key.fill(0xbb);

    const auto original_preserved_created =
        preserved_created.relay_public_key;

    const bool short_created_accepted =
        deserialize_circuit_created(
            short_payload,
            preserved_created
        );

    all_passed &=
        expect(
            !short_created_accepted,
            "31-byte CIRCUIT_CREATED payload is rejected"
        );

    all_passed &=
        expect(
            preserved_created.relay_public_key ==
                original_preserved_created,
            "failed CIRCUIT_CREATED parse preserves caller output"
        );

    const bool long_created_accepted =
        deserialize_circuit_created(
            long_payload,
            preserved_created
        );

    all_passed &=
        expect(
            !long_created_accepted,
            "33-byte CIRCUIT_CREATED payload is rejected"
        );

    if (!all_passed) {
        std::cerr << "Circuit handshake tests: FAILED\n";
        return 1;
    }

    std::cout << "Circuit handshake tests: PASS\n";
    return 0;
}
