#pragma once

#include <utility>

#include <string_view>

#include <aegis/protocol/constants.hpp>

#include <aegis/protocol/cell_serialization.hpp>

#include <aegis/protocol/circuit_handshake.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace aegis::protocol {

inline constexpr std::size_t max_extension_relay_id_size{32};

struct CircuitExtendPayload
{
    std::string relay_id{};
    CircuitHandshakePublicKey client_public_key{};
};

struct CircuitExtendedPayload
{
    std::string relay_id{};
    CircuitHandshakePublicKey relay_public_key{};
};

using SerializedCircuitExtension =
    std::vector<std::uint8_t>;

[[nodiscard]]
bool serialize_circuit_extend(
    const CircuitExtendPayload& payload,
    SerializedCircuitExtension& output
);

[[nodiscard]]
bool deserialize_circuit_extend(
    std::span<const std::uint8_t> bytes,
    CircuitExtendPayload& payload
);

[[nodiscard]]
bool serialize_circuit_extended(
    const CircuitExtendedPayload& payload,
    SerializedCircuitExtension& output
);

[[nodiscard]]
bool deserialize_circuit_extended(
    std::span<const std::uint8_t> bytes,
    CircuitExtendedPayload& payload
);

// Plaintext inside the authenticated extension layer:
// one-byte relay ID length, relay ID, then one serialized v2 cell.
struct HybridExtensionEnvelope
{
    std::string relay_id{};
    Cell handshake{};
};

enum class HybridExtensionKind { request, reply };

namespace detail {

inline bool valid_hybrid_extension_relay_id(std::string_view id)
{
    return !id.empty() && id.size() <= max_extension_relay_id_size &&
        id.find_first_not_of(
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
            == std::string_view::npos;
}

inline bool valid_hybrid_extension_handshake(
    const Cell& cell, HybridExtensionKind kind)
{
    if (cell.header.protocol_version != hybrid_protocol_version ||
        cell.header.circuit_id == 0) {
        return false;
    }

    const auto type = cell.header.message_type;
    if (kind == HybridExtensionKind::request) {
        return type == MessageType::circuit_create ||
            type == MessageType::circuit_confirm;
    }
    return type == MessageType::circuit_created ||
        type == MessageType::circuit_confirmed;
}

} // namespace detail

[[nodiscard]] inline bool serialize_hybrid_extension(
    const HybridExtensionEnvelope& envelope,
    HybridExtensionKind kind,
    SerializedCircuitExtension& output)
{
    if (!detail::valid_hybrid_extension_relay_id(envelope.relay_id) ||
        !detail::valid_hybrid_extension_handshake(envelope.handshake, kind)) {
        return false;
    }

    const auto wire = serialize_cell(envelope.handshake);
    if (!wire.success()) {
        return false;
    }

    SerializedCircuitExtension candidate;
    candidate.reserve(1 + envelope.relay_id.size() + wire.bytes.size());
    candidate.push_back(static_cast<std::uint8_t>(envelope.relay_id.size()));
    candidate.insert(candidate.end(), envelope.relay_id.begin(), envelope.relay_id.end());
    candidate.insert(candidate.end(), wire.bytes.begin(), wire.bytes.end());
    output = std::move(candidate);
    return true;
}

[[nodiscard]] inline bool deserialize_hybrid_extension(
    std::span<const std::uint8_t> bytes,
    HybridExtensionKind kind,
    HybridExtensionEnvelope& output)
{
    if (bytes.empty()) {
        return false;
    }

    const std::size_t id_size = bytes.front();
    if (id_size == 0 || id_size > max_extension_relay_id_size ||
        bytes.size() < 1 + id_size + header_size) {
        return false;
    }

    HybridExtensionEnvelope candidate;
    candidate.relay_id.assign(
        reinterpret_cast<const char*>(bytes.data() + 1), id_size);
    if (!detail::valid_hybrid_extension_relay_id(candidate.relay_id) ||
        !deserialize_cell(bytes.subspan(1 + id_size), candidate.handshake).success() ||
        bytes.size() !=
            1 + id_size + header_size +
                candidate.handshake.payload.size() ||
        !detail::valid_hybrid_extension_handshake(candidate.handshake, kind)) {
        return false;
    }

    output = std::move(candidate);
    return true;
}

struct GrantedExtensionRequest
{
    HybridExtensionEnvelope extension{};
    std::vector<std::uint8_t> signed_grant{};
};

// The marker is outside the range of legacy relay ID lengths.
inline constexpr std::uint8_t granted_extension_marker{0x47};
inline constexpr std::uint8_t granted_extension_version{1};
inline constexpr std::size_t granted_extension_prefix_size{4};
inline constexpr std::size_t max_granted_extension_grant_size{4608};

[[nodiscard]] inline bool serialize_granted_extension_request(
    const GrantedExtensionRequest& request,
    SerializedCircuitExtension& output)
{
    const auto size = request.signed_grant.size();
    SerializedCircuitExtension extension{};
    if (size == 0 || size > max_granted_extension_grant_size ||
        !serialize_hybrid_extension(
            request.extension, HybridExtensionKind::request, extension)) {
        return false;
    }

    SerializedCircuitExtension candidate{
        granted_extension_marker, granted_extension_version,
        static_cast<std::uint8_t>(size >> 8U), static_cast<std::uint8_t>(size)
    };
    candidate.reserve(candidate.size() + size + extension.size());
    candidate.insert(
        candidate.end(), request.signed_grant.begin(), request.signed_grant.end());
    candidate.insert(candidate.end(), extension.begin(), extension.end());
    output = std::move(candidate);
    return true;
}

[[nodiscard]] inline bool deserialize_granted_extension_request(
    std::span<const std::uint8_t> bytes,
    GrantedExtensionRequest& output)
{
    if (bytes.size() < granted_extension_prefix_size ||
        bytes[0] != granted_extension_marker ||
        bytes[1] != granted_extension_version) {
        return false;
    }

    const std::size_t size = (std::size_t{bytes[2]} << 8U) | bytes[3];
    bytes = bytes.subspan(granted_extension_prefix_size);
    if (size == 0 || size > max_granted_extension_grant_size ||
        size >= bytes.size()) {
        return false;
    }

    GrantedExtensionRequest candidate{};
    if (!deserialize_hybrid_extension(
            bytes.subspan(size), HybridExtensionKind::request, candidate.extension)) {
        return false;
    }
    candidate.signed_grant.assign(bytes.begin(), bytes.begin() + size);
    output = std::move(candidate);
    return true;
}

} // namespace aegis::protocol
