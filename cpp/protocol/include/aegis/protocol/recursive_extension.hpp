#pragma once

#include <aegis/protocol/circuit_extension.hpp>

namespace aegis::protocol {

// Separate from direct extension and granted extension.
// This envelope must be carried inside an authenticated
// extension layer and forwarded only to an authorized
// established downstream circuit.

inline constexpr std::uint8_t recursive_extension_marker{0x52};
inline constexpr std::uint8_t recursive_extension_version{1};

enum class RecursiveExtensionKind : std::uint8_t {
    request = 1,
    reply = 2
};

struct RecursiveExtensionEnvelope {
    Cell downstream{};
};

[[nodiscard]] inline bool valid_recursive_extension(
    const Cell& cell,
    RecursiveExtensionKind kind)
{
    if (cell.header.protocol_version != hybrid_protocol_version ||
        cell.header.circuit_id == 0 ||
        cell.header.sequence_number == 0 ||
        cell.payload.empty()) {
        return false;
    }

    switch (kind) {
    case RecursiveExtensionKind::request:
        return cell.header.message_type ==
            MessageType::circuit_extend;

    case RecursiveExtensionKind::reply:
        return cell.header.message_type ==
            MessageType::circuit_extended;
    }

    return false;
}

[[nodiscard]] inline bool serialize_recursive_extension(
    const RecursiveExtensionEnvelope& envelope,
    RecursiveExtensionKind kind,
    SerializedCircuitExtension& output)
{
    output.clear();

    if (!valid_recursive_extension(envelope.downstream, kind))
        return false;

    const auto wire = serialize_cell(envelope.downstream);

    if (!wire.success() || wire.bytes.size() > 65533)
        return false;

    SerializedCircuitExtension candidate{
        recursive_extension_marker,
        recursive_extension_version,
        static_cast<std::uint8_t>(kind)
    };

    candidate.insert(
        candidate.end(),
        wire.bytes.begin(),
        wire.bytes.end());

    output = std::move(candidate);

    return true;
}

[[nodiscard]] inline bool deserialize_recursive_extension(
    std::span<const std::uint8_t> bytes,
    RecursiveExtensionKind kind,
    RecursiveExtensionEnvelope& output)
{
    output = {};

    if (bytes.size() <= 3 ||
        bytes.size() > 65536 ||
        bytes[0] != recursive_extension_marker ||
        bytes[1] != recursive_extension_version ||
        bytes[2] != static_cast<std::uint8_t>(kind)) {
        return false;
    }

    RecursiveExtensionEnvelope candidate{};

    const auto inner_wire = bytes.subspan(3);

    const auto parsed = deserialize_cell(
        inner_wire, candidate.downstream);

    if (!parsed.success() ||
        parsed.bytes_consumed != inner_wire.size() ||
        !valid_recursive_extension(
            candidate.downstream, kind)) {
        return false;
    }

    output = std::move(candidate);

    return true;
}

} // namespace aegis::protocol
