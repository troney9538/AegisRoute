#include <aegis/crypto/cell_crypto_context.hpp>

#include <array>
#include <cstddef>

namespace aegis::crypto {

namespace {

template <typename Integer>
void append_big_endian(
    CellAad& output,
    const Integer value)
{
    constexpr std::size_t width{
        sizeof(Integer)
    };

    for (std::size_t index = 0;
         index < width;
         ++index) {

        const std::size_t shift =
            (width - 1U - index) * 8U;

        output.push_back(
            static_cast<std::uint8_t>(
                value >> shift
            )
        );
    }
}

} // namespace

CellAad make_cell_aad(
    const std::uint8_t protocol_version,
    const aegis::common::CircuitId circuit_id,
    const aegis::common::SequenceNumber sequence_number,
    const std::string_view relay_id)
{
    CellAad aad{};

    constexpr std::array<std::uint8_t, 4> label{
        'A', 'E', 'G', 'I'
    };

    aad.reserve(
        label.size() +
        1U +
        sizeof(circuit_id) +
        sizeof(sequence_number) +
        relay_id.size()
    );

    aad.insert(
        aad.end(),
        label.begin(),
        label.end()
    );

    aad.push_back(protocol_version);

    append_big_endian(
        aad,
        circuit_id
    );

    append_big_endian(
        aad,
        sequence_number
    );

    aad.insert(
        aad.end(),
        relay_id.begin(),
        relay_id.end()
    );

    return aad;
}

ChaCha20Poly1305Nonce make_cell_nonce(
    const aegis::common::SequenceNumber sequence_number)
{
    ChaCha20Poly1305Nonce nonce{};

    /*
     * Bytes 0-3 are currently the client-to-relay
     * direction/domain separator and remain zero.
     *
     * Bytes 4-11 contain the 64-bit sequence number
     * in network byte order.
     *
     * A per-circuit hop key plus monotonically unique
     * sequence numbers therefore gives a unique nonce
     * for this direction under that key.
     */

    for (std::size_t index = 0;
         index < sizeof(sequence_number);
         ++index) {

        const std::size_t shift =
            (sizeof(sequence_number) - 1U - index) * 8U;

        nonce[4U + index] =
            static_cast<std::uint8_t>(
                sequence_number >> shift
            );
    }

    return nonce;
}

} // namespace aegis::crypto
