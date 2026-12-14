#pragma once

#include <aegis/control/native_terminal_initiator_binding.hpp>
#include <aegis/control/native_handshake_wire.hpp>
#include <aegis/protocol/constants.hpp>

#include <algorithm>
#include <array>
#include <span>
#include <utility>
#include <vector>

namespace aegis::control {

inline constexpr std::array<std::uint8_t, 5>
    native_terminal_admission_magic{'A', 'G', 'T', 'A', 1};

inline constexpr std::size_t
    max_native_terminal_admission_size =
        aegis::protocol::max_payload_size;

struct NativeTerminalAdmission {
    SignedNativeTerminalAuthorization authorization{};
    NativeTerminalInitiatorBinding ownership{};
    NativeHandshakeEnvelope handshake{};
};

[[nodiscard]] inline bool encode_native_terminal_admission(
    const NativeTerminalAdmission& admission,
    std::vector<std::uint8_t>& output)
{
    std::vector<std::uint8_t> authorization{};
    std::vector<std::uint8_t> ownership_body{};
    std::vector<std::uint8_t> terminal_body{};
    std::vector<std::uint8_t> handshake{};

    if (!encode_native_terminal_wire(
            admission.authorization, authorization) ||
        !encode_native_terminal_binding(
            admission.authorization.binding, terminal_body) ||
        !encode_native_terminal_binding(
            admission.ownership.terminal, ownership_body) ||
        terminal_body != ownership_body ||
        !encode_native_terminal_initiator_binding(
            admission.ownership, ownership_body) ||
        !encode_native_handshake(
            admission.handshake, handshake)) {
        return false;
    }

    std::vector<std::uint8_t> wire(
        native_terminal_admission_magic.begin(),
        native_terminal_admission_magic.end());

    const auto append = [&](const auto& field) {
        const auto length =
            static_cast<std::uint32_t>(field.size());

        for (int shift = 24; shift >= 0; shift -= 8) {
            wire.push_back(
                static_cast<std::uint8_t>(length >> shift));
        }

        wire.insert(
            wire.end(), field.begin(), field.end());
    };

    append(authorization);
    append(admission.ownership.initiator_id);
    append(admission.ownership.initiator_keys.ed25519);
    append(admission.ownership.initiator_keys.ml_dsa_65);
    append(admission.ownership.signature.ed25519);
    append(admission.ownership.signature.ml_dsa_65);
    append(handshake);

    if (wire.size() > max_native_terminal_admission_size) {
        return false;
    }

    output = std::move(wire);
    return true;
}

[[nodiscard]] inline bool decode_native_terminal_admission(
    std::span<const std::uint8_t> wire,
    NativeTerminalAdmission& output)
{
    if (wire.size() <
            native_terminal_admission_magic.size() + 28 ||
        wire.size() > max_native_terminal_admission_size ||
        !std::equal(
            native_terminal_admission_magic.begin(),
            native_terminal_admission_magic.end(),
            wire.begin())) {
        return false;
    }

    std::size_t offset =
        native_terminal_admission_magic.size();

    const auto read =
        [&](std::span<const std::uint8_t>& field,
            std::size_t limit) {
            if (wire.size() - offset < 4) {
                return false;
            }

            std::uint32_t length = 0;

            for (int i = 0; i < 4; ++i) {
                length = (length << 8) | wire[offset++];
            }

            if (length == 0 ||
                length > limit ||
                length > wire.size() - offset) {
                return false;
            }

            field = wire.subspan(offset, length);
            offset += length;
            return true;
        };

    const auto read_fixed = [&](auto& field) {
        std::span<const std::uint8_t> bytes{};

        if (!read(bytes, field.size()) ||
            bytes.size() != field.size()) {
            return false;
        }

        std::copy(
            bytes.begin(), bytes.end(), field.begin());

        return true;
    };

    NativeTerminalAdmission candidate{};
    std::span<const std::uint8_t> authorization{};
    std::span<const std::uint8_t> identity{};
    std::span<const std::uint8_t> handshake{};

    if (!read(
            authorization,
            max_native_terminal_wire_size) ||
        !decode_native_terminal_wire(
            authorization,
            candidate.authorization) ||
        !read(identity, 128)) {
        return false;
    }

    candidate.ownership.terminal =
        candidate.authorization.binding;

    candidate.ownership.initiator_id.assign(
        reinterpret_cast<const char*>(identity.data()),
        identity.size());

    if (!read_fixed(
            candidate.ownership.initiator_keys.ed25519) ||
        !read_fixed(
            candidate.ownership.initiator_keys.ml_dsa_65) ||
        !read_fixed(
            candidate.ownership.signature.ed25519) ||
        !read_fixed(
            candidate.ownership.signature.ml_dsa_65) ||
        !read(
            handshake,
            max_native_handshake_wire_size) ||
        !decode_native_handshake(
            handshake, candidate.handshake) ||
        offset != wire.size()) {
        return false;
    }

    std::vector<std::uint8_t> canonical{};

    if (!encode_native_terminal_admission(
            candidate, canonical) ||
        canonical.size() != wire.size() ||
        !std::equal(
            canonical.begin(),
            canonical.end(),
            wire.begin())) {
        return false;
    }

    output = std::move(candidate);
    return true;
}

// Decoding alone never authorizes a circuit.
// Trust and expected identity must be independently resolved.

[[nodiscard]] inline bool verify_native_terminal_admission(
    std::span<const std::uint8_t> wire,
    const NativeTerminalTrustContext& trusted,
    std::uint64_t expected_circuit_id,
    ExtensionGrantDirection expected_direction,
    std::string_view expected_initiator_id,
    const crypto::HybridPublicKeys& trusted_peer_keys,
    std::uint64_t now,
    NativeTerminalAdmission& output)
{
    NativeTerminalAdmission candidate{};

    if (!decode_native_terminal_admission(
            wire, candidate) ||
        !verify_bound_terminal_handshake(
            candidate.ownership,
            candidate.authorization,
            trusted,
            expected_circuit_id,
            expected_direction,
            expected_initiator_id,
            trusted_peer_keys,
            candidate.handshake.request,
            candidate.handshake.signature,
            now)) {
        return false;
    }

    output = std::move(candidate);
    return true;
}

} // namespace aegis::control
