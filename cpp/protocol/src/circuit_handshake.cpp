#include <aegis/protocol/circuit_handshake.hpp>

#include <algorithm>

namespace aegis::protocol {

SerializedCircuitCreate serialize_circuit_create(
    const CircuitCreatePayload& payload
)
{
    return payload.client_public_key;
}

bool deserialize_circuit_create(
    std::span<const std::uint8_t> bytes,
    CircuitCreatePayload& payload
)
{
    if (bytes.size() != circuit_handshake_public_key_size) {
        return false;
    }

    CircuitCreatePayload candidate{};

    std::copy(
        bytes.begin(),
        bytes.end(),
        candidate.client_public_key.begin()
    );

    payload = candidate;
    return true;
}

SerializedCircuitCreated serialize_circuit_created(
    const CircuitCreatedPayload& payload
)
{
    return payload.relay_public_key;
}

bool deserialize_circuit_created(
    std::span<const std::uint8_t> bytes,
    CircuitCreatedPayload& payload
)
{
    if (bytes.size() != circuit_handshake_public_key_size) {
        return false;
    }

    CircuitCreatedPayload candidate{};

    std::copy(
        bytes.begin(),
        bytes.end(),
        candidate.relay_public_key.begin()
    );

    payload = candidate;
    return true;
}

} // namespace aegis::protocol
