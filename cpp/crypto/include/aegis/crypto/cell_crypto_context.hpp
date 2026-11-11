#pragma once

#include <aegis/common/types.hpp>
#include <aegis/crypto/chacha20_poly1305.hpp>

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace aegis::crypto {

using CellAad = std::vector<std::uint8_t>;

[[nodiscard]]
CellAad make_cell_aad(
    std::uint8_t protocol_version,
    aegis::common::CircuitId circuit_id,
    aegis::common::SequenceNumber sequence_number,
    std::string_view relay_id
);

[[nodiscard]]
ChaCha20Poly1305Nonce make_cell_nonce(
    aegis::common::SequenceNumber sequence_number
);

} // namespace aegis::crypto
