#include <aegis/protocol/circuit_extension.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <utility>

namespace aegis::protocol {
namespace {

[[nodiscard]]
bool valid_relay_id(std::string_view id)
{
    if (id.empty() ||
        id.size() > max_extension_relay_id_size) {
        return false;
    }

    for (const unsigned char character : id) {
        const bool uppercase =
            character >= 'A' && character <= 'Z';

        const bool lowercase =
            character >= 'a' && character <= 'z';

        const bool digit =
            character >= '0' && character <= '9';

        if (!uppercase && !lowercase && !digit &&
            character != '-' && character != '_') {
            return false;
        }
    }

    return true;
}

[[nodiscard]]
bool serialize_extension(
    std::string_view relay_id,
    const CircuitHandshakePublicKey& public_key,
    SerializedCircuitExtension& output
)
{
    if (!valid_relay_id(relay_id)) {
        return false;
    }

    SerializedCircuitExtension candidate;

    candidate.reserve(
        1U + relay_id.size() + public_key.size()
    );

    candidate.push_back(
        static_cast<std::uint8_t>(relay_id.size())
    );

    for (const unsigned char character : relay_id) {
        candidate.push_back(character);
    }

    candidate.insert(
        candidate.end(),
        public_key.begin(),
        public_key.end()
    );

    output = std::move(candidate);
    return true;
}

[[nodiscard]]
bool deserialize_extension(
    std::span<const std::uint8_t> bytes,
    std::string& relay_id,
    CircuitHandshakePublicKey& public_key
)
{
    constexpr std::size_t minimum_size{
        1U + circuit_handshake_public_key_size
    };

    if (bytes.size() < minimum_size) {
        return false;
    }

    const auto id_length =
        static_cast<std::size_t>(bytes[0]);

    if (id_length == 0U ||
        id_length > max_extension_relay_id_size) {
        return false;
    }

    const auto expected_size =
        1U + id_length + circuit_handshake_public_key_size;

    if (bytes.size() != expected_size) {
        return false;
    }

    std::string candidate_id;

    candidate_id.reserve(id_length);

    for (std::size_t index = 0; index < id_length; ++index) {
        candidate_id.push_back(
            static_cast<char>(bytes[1U + index])
        );
    }

    if (!valid_relay_id(candidate_id)) {
        return false;
    }

    CircuitHandshakePublicKey candidate_key{};

    std::copy_n(
        bytes.begin() + 1U + id_length,
        candidate_key.size(),
        candidate_key.begin()
    );

    relay_id = std::move(candidate_id);
    public_key = candidate_key;

    return true;
}

} // namespace

bool serialize_circuit_extend(
    const CircuitExtendPayload& payload,
    SerializedCircuitExtension& output
)
{
    return serialize_extension(
        payload.relay_id,
        payload.client_public_key,
        output
    );
}

bool deserialize_circuit_extend(
    std::span<const std::uint8_t> bytes,
    CircuitExtendPayload& payload
)
{
    CircuitExtendPayload candidate{};

    if (!deserialize_extension(
            bytes,
            candidate.relay_id,
            candidate.client_public_key
        )) {
        return false;
    }

    payload = std::move(candidate);
    return true;
}

bool serialize_circuit_extended(
    const CircuitExtendedPayload& payload,
    SerializedCircuitExtension& output
)
{
    return serialize_extension(
        payload.relay_id,
        payload.relay_public_key,
        output
    );
}

bool deserialize_circuit_extended(
    std::span<const std::uint8_t> bytes,
    CircuitExtendedPayload& payload
)
{
    CircuitExtendedPayload candidate{};

    if (!deserialize_extension(
            bytes,
            candidate.relay_id,
            candidate.relay_public_key
        )) {
        return false;
    }

    payload = std::move(candidate);
    return true;
}

} // namespace aegis::protocol
