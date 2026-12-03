#include <aegis/crypto/cell_crypto_context.hpp>

#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <string_view>

namespace {

bool expect(
    const bool condition,
    const std::string_view description)
{
    if (!condition) {
        std::cerr
            << "FAIL: "
            << description
            << '\n';

        return false;
    }

    std::cout
        << "PASS: "
        << description
        << '\n';

    return true;
}

} // namespace

int main()
{

    {
        using namespace aegis::crypto;
        constexpr auto request = ExtensionDirection::request;
        constexpr auto reply = ExtensionDirection::reply;
        ChaCha20Poly1305Key key{};
        const std::vector<std::uint8_t> payload{1, 2, 3};
        SerializedOnionLayer wire{};
        std::vector<std::uint8_t> decoded{};

        if (make_extension_nonce(9, request) == make_cell_nonce(9) ||
            make_extension_nonce(9, request) == make_extension_nonce(9, reply) ||
            !seal_extension_layer(key, 2, 41, 9, "A1", request, payload, wire) ||
            !open_extension_layer(key, 2, 41, 9, "A1", request, wire, decoded) ||
            decoded != payload ||
            open_extension_layer(key, 2, 41, 9, "A1", reply, wire, decoded) ||
            open_extension_layer(key, 2, 41, 10, "A1", request, wire, decoded)) {
            std::cerr << "Extension layer round trip or nonce domain check failed\n";
            return 1;
        }

        wire.back() ^= 1;
        if (open_extension_layer(key, 2, 41, 9, "A1", request, wire, decoded) ||
            decoded != payload) {
            std::cerr << "Extension layer accepted modified ciphertext or changed output\n";
            return 1;
        }
    }


    {
        using namespace aegis::crypto;
        constexpr auto request = ExtensionDirection::request;
        constexpr auto reply = ExtensionDirection::reply;
        const auto context = make_extension_aad(2, 41, 9, "A1", request);

        if (context == make_cell_aad(2, 41, 9, "A1") ||
            context == make_extension_aad(2, 41, 9, "A1", reply) ||
            context == make_extension_aad(1, 41, 9, "A1", request) ||
            context == make_extension_aad(2, 42, 9, "A1", request) ||
            context == make_extension_aad(2, 41, 10, "A1", request) ||
            context == make_extension_aad(2, 41, 9, "B1", request)) {
            std::cerr << "Extension authentication context was not distinct\n";
            return 1;
        }
    }

    using namespace aegis::crypto;

    bool all_passed{true};

    constexpr std::uint8_t protocol_version{1};
    constexpr aegis::common::CircuitId circuit_id{42};
    constexpr aegis::common::SequenceNumber sequence{2};

    const CellAad aad =
        make_cell_aad(
            protocol_version,
            circuit_id,
            sequence,
            "A1"
        );

    const CellAad same_aad =
        make_cell_aad(
            protocol_version,
            circuit_id,
            sequence,
            "A1"
        );

    all_passed &=
        expect(
            aad == same_aad,
            "identical cell context produces identical AAD"
        );

    const CellAad different_sequence_aad =
        make_cell_aad(
            protocol_version,
            circuit_id,
            sequence + 1U,
            "A1"
        );

    all_passed &=
        expect(
            aad != different_sequence_aad,
            "different sequence changes AAD"
        );

    const CellAad different_circuit_aad =
        make_cell_aad(
            protocol_version,
            circuit_id + 1U,
            sequence,
            "A1"
        );

    all_passed &=
        expect(
            aad != different_circuit_aad,
            "different circuit changes AAD"
        );

    const CellAad different_relay_aad =
        make_cell_aad(
            protocol_version,
            circuit_id,
            sequence,
            "A2"
        );

    all_passed &=
        expect(
            aad != different_relay_aad,
            "different relay identity changes AAD"
        );

    const CellAad different_version_aad =
        make_cell_aad(
            protocol_version + 1U,
            circuit_id,
            sequence,
            "A1"
        );

    all_passed &=
        expect(
            aad != different_version_aad,
            "different protocol version changes AAD"
        );

    const ChaCha20Poly1305Nonce nonce =
        make_cell_nonce(sequence);

    const ChaCha20Poly1305Nonce same_nonce =
        make_cell_nonce(sequence);

    all_passed &=
        expect(
            nonce == same_nonce,
            "same sequence produces same nonce"
        );

    const ChaCha20Poly1305Nonce next_nonce =
        make_cell_nonce(sequence + 1U);

    all_passed &=
        expect(
            nonce != next_nonce,
            "different sequence produces different nonce"
        );

    all_passed &=
        expect(
            nonce[0] == 0U &&
            nonce[1] == 0U &&
            nonce[2] == 0U &&
            nonce[3] == 0U,
            "client-to-relay nonce direction prefix is zero"
        );

    all_passed &=
        expect(
            nonce[4] == 0U &&
            nonce[5] == 0U &&
            nonce[6] == 0U &&
            nonce[7] == 0U &&
            nonce[8] == 0U &&
            nonce[9] == 0U &&
            nonce[10] == 0U &&
            nonce[11] == 2U,
            "sequence 2 is encoded big-endian in nonce"
        );

    if (!all_passed) {
        std::cerr
            << "Cell crypto context tests: FAILED\n";

        return EXIT_FAILURE;
    }

    std::cout
        << "Cell crypto context tests: PASS\n";

    return EXIT_SUCCESS;
}
