#pragma once

#include <aegis/protocol/cell.hpp>
#include <aegis/protocol/cell_serialization.hpp>
#include <aegis/protocol/constants.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>
#include <vector>

namespace aegis::protocol {

// A retirement envelope contains the local authenticated
// retirement cell and opaque downstream retirement bytes.
//
// Framing alone does not authenticate either component.
// Runtime processing must authenticate the local retirement
// before forwarding or changing circuit state.

inline constexpr std::uint8_t
    recursive_retirement_marker{0x44};

inline constexpr std::uint8_t
    recursive_retirement_version{1};

inline constexpr std::size_t
    recursive_retirement_prefix_size{6};

struct RecursiveRetirementEnvelope {
    Cell local{};
    std::vector<std::uint8_t> downstream{};
};

[[nodiscard]] inline bool valid_local_retirement(
    const Cell& cell)
{
    return
        cell.header.protocol_version ==
            hybrid_protocol_version &&
        cell.header.message_type ==
            MessageType::circuit_destroy &&
        cell.header.flags == 0 &&
        cell.header.circuit_id != 0 &&
        cell.header.sequence_number != 0 &&
        cell.payload.size() == 32;
}

[[nodiscard]] inline bool serialize_recursive_retirement(
    const RecursiveRetirementEnvelope& envelope,
    std::vector<std::uint8_t>& output)
{
    output.clear();

    if (!valid_local_retirement(envelope.local))
        return false;

    const auto local = serialize_cell(envelope.local);

    if (!local.success())
        return false;

    const auto local_size = local.bytes.size();

    if (local_size >
            max_payload_size -
                recursive_retirement_prefix_size ||
        envelope.downstream.size() >
            max_payload_size -
                recursive_retirement_prefix_size -
                local_size) {
        return false;
    }

    const auto length =
        static_cast<std::uint32_t>(local_size);

    output.reserve(
        recursive_retirement_prefix_size +
        local_size +
        envelope.downstream.size());

    output.push_back(recursive_retirement_marker);
    output.push_back(recursive_retirement_version);

    for (int shift = 24; shift >= 0; shift -= 8) {
        output.push_back(
            static_cast<std::uint8_t>(length >> shift));
    }

    output.insert(
        output.end(),
        local.bytes.begin(),
        local.bytes.end());

    output.insert(
        output.end(),
        envelope.downstream.begin(),
        envelope.downstream.end());

    return true;
}

[[nodiscard]] inline bool deserialize_recursive_retirement(
    std::span<const std::uint8_t> input,
    RecursiveRetirementEnvelope& output)
{
    output = {};

    if (input.size() <
            recursive_retirement_prefix_size ||
        input.size() > max_payload_size ||
        input[0] != recursive_retirement_marker ||
        input[1] != recursive_retirement_version) {
        return false;
    }

    std::uint32_t local_size{0};

    for (std::size_t i = 2; i < 6; ++i) {
        local_size =
            (local_size << 8) |
            static_cast<std::uint32_t>(input[i]);
    }

    if (local_size != header_size + 32 ||
        local_size >
            input.size() -
                recursive_retirement_prefix_size) {
        return false;
    }

    const auto local_wire = input.subspan(
        recursive_retirement_prefix_size,
        local_size);

    Cell local_cell{};

    const auto decoded =
        deserialize_cell(local_wire, local_cell);

    if (!decoded.success() ||
        decoded.bytes_consumed != local_wire.size() ||
        !valid_local_retirement(local_cell)) {
        return false;
    }

    RecursiveRetirementEnvelope candidate{};

    candidate.local = std::move(local_cell);

    const auto downstream = input.subspan(
        recursive_retirement_prefix_size + local_size);

    candidate.downstream.assign(
        downstream.begin(),
        downstream.end());

    output = std::move(candidate);

    return true;
}

} // namespace aegis::protocol
