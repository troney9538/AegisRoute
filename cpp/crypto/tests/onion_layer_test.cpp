#include <aegis/crypto/onion_layer.hpp>

#include <algorithm>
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
    bool all_passed{true};

    aegis::crypto::OnionLayer original{};

    for (std::size_t index = 0;
         index < original.nonce.size();
         ++index) {
        original.nonce[index] =
            static_cast<std::uint8_t>(0x10U + index);
    }

    for (std::size_t index = 0;
         index < original.tag.size();
         ++index) {
        original.tag[index] =
            static_cast<std::uint8_t>(0x40U + index);
    }

    original.ciphertext = {
        0xde, 0xad, 0xbe, 0xef,
        0x01, 0x02, 0x03, 0x04
    };

    aegis::crypto::SerializedOnionLayer serialized{};

    const bool serialization_success =
        aegis::crypto::serialize_onion_layer(
            original,
            serialized
        );

    all_passed &=
        expect(
            serialization_success,
            "onion layer serialization succeeds"
        );

    all_passed &=
        expect(
            serialized.size() ==
                aegis::crypto::onion_layer_header_size +
                original.ciphertext.size(),
            "serialized size matches header plus ciphertext"
        );

    const std::size_t length_offset =
        aegis::crypto::chacha20_poly1305_nonce_size +
        aegis::crypto::chacha20_poly1305_tag_size;

    const bool length_is_big_endian =
        serialized.size() >=
            aegis::crypto::onion_layer_header_size &&
        serialized[length_offset] == 0x00 &&
        serialized[length_offset + 1U] == 0x00 &&
        serialized[length_offset + 2U] == 0x00 &&
        serialized[length_offset + 3U] == 0x08;

    all_passed &=
        expect(
            length_is_big_endian,
            "ciphertext length uses big-endian encoding"
        );

    aegis::crypto::OnionLayer decoded{};

    const bool deserialization_success =
        aegis::crypto::deserialize_onion_layer(
            serialized,
            decoded
        );

    all_passed &=
        expect(
            deserialization_success,
            "serialized onion layer parses successfully"
        );

    all_passed &=
        expect(
            decoded.nonce == original.nonce,
            "parsed nonce matches original"
        );

    all_passed &=
        expect(
            decoded.tag == original.tag,
            "parsed authentication tag matches original"
        );

    all_passed &=
        expect(
            decoded.ciphertext == original.ciphertext,
            "parsed ciphertext matches original"
        );

    auto truncated = serialized;
    truncated.pop_back();

    aegis::crypto::OnionLayer preserved{};
    preserved.nonce.fill(0xaa);
    preserved.tag.fill(0xbb);
    preserved.ciphertext = {0xcc, 0xdd};

    const auto preserved_nonce = preserved.nonce;
    const auto preserved_tag = preserved.tag;
    const auto preserved_ciphertext =
        preserved.ciphertext;

    const bool truncated_accepted =
        aegis::crypto::deserialize_onion_layer(
            truncated,
            preserved
        );

    all_passed &=
        expect(
            !truncated_accepted,
            "truncated onion layer is rejected"
        );

    all_passed &=
        expect(
            preserved.nonce == preserved_nonce &&
            preserved.tag == preserved_tag &&
            preserved.ciphertext == preserved_ciphertext,
            "failed parse preserves caller output"
        );

    auto trailing = serialized;
    trailing.push_back(0xff);

    const bool trailing_accepted =
        aegis::crypto::deserialize_onion_layer(
            trailing,
            preserved
        );

    all_passed &=
        expect(
            !trailing_accepted,
            "trailing onion layer data is rejected"
        );

    auto invalid_length = serialized;

    invalid_length[length_offset] = 0x00;
    invalid_length[length_offset + 1U] = 0x00;
    invalid_length[length_offset + 2U] = 0x00;
    invalid_length[length_offset + 3U] = 0x09;

    const bool invalid_length_accepted =
        aegis::crypto::deserialize_onion_layer(
            invalid_length,
            preserved
        );

    all_passed &=
        expect(
            !invalid_length_accepted,
            "mismatched ciphertext length is rejected"
        );

    std::vector<std::uint8_t> short_input(
        aegis::crypto::onion_layer_header_size - 1U,
        0x00
    );

    const bool short_input_accepted =
        aegis::crypto::deserialize_onion_layer(
            short_input,
            preserved
        );

    all_passed &=
        expect(
            !short_input_accepted,
            "input shorter than onion header is rejected"
        );

    if (!all_passed) {
        std::cerr << "Onion layer tests: FAILED\n";
        return 1;
    }

    std::cout << "Onion layer tests: PASS\n";
    return 0;
}
