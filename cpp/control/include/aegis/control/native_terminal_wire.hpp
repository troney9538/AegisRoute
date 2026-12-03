#pragma once

#include <aegis/control/native_terminal_authorization.hpp>

#include <algorithm>
#include <array>
#include <span>

namespace aegis::control {

inline constexpr std::size_t
    max_native_terminal_wire_size = 8192;

inline constexpr std::array<std::uint8_t, 5>
    native_terminal_magic{'A', 'G', 'N', 'T', 1};

[[nodiscard]] inline bool encode_native_terminal_wire(
    const SignedNativeTerminalAuthorization& authorization,
    std::vector<std::uint8_t>& output)
{
    std::vector<std::uint8_t> body{};

    if (!encode_native_terminal_binding(
            authorization.binding, body)) {
        return false;
    }

    std::vector<std::uint8_t> wire(
        native_terminal_magic.begin(),
        native_terminal_magic.end());

    wire.insert(wire.end(), body.begin(), body.end());

    const auto& sig = authorization.signature;

    wire.insert(
        wire.end(),
        sig.ed25519.begin(),
        sig.ed25519.end());

    wire.insert(
        wire.end(),
        sig.ml_dsa_65.begin(),
        sig.ml_dsa_65.end());

    if (wire.size() > max_native_terminal_wire_size) {
        return false;
    }

    output = std::move(wire);
    return true;
}

[[nodiscard]] inline bool decode_native_terminal_wire(
    std::span<const std::uint8_t> wire,
    SignedNativeTerminalAuthorization& output)
{
    constexpr std::string_view domain{
        "AegisRoute/NativeTerminalAuthorization/v1"
    };

    if (wire.size() > max_native_terminal_wire_size ||
        wire.size() <
            native_terminal_magic.size() + domain.size() + 1 ||
        !std::equal(
            native_terminal_magic.begin(),
            native_terminal_magic.end(),
            wire.begin())) {
        return false;
    }

    std::size_t pos = native_terminal_magic.size();

    if (!std::equal(
            domain.begin(), domain.end(),
            wire.begin() + pos)) {
        return false;
    }

    pos += domain.size();

    if (wire[pos++] != 0) {
        return false;
    }

    SignedNativeTerminalAuthorization candidate{};
    auto& b = candidate.binding;

    const auto read_u8 = [&](std::uint8_t& value) {
        if (pos >= wire.size()) {
            return false;
        }

        value = wire[pos++];
        return true;
    };

    const auto read_u64 = [&](std::uint64_t& value) {
        if (wire.size() - pos < 8) {
            return false;
        }

        value = 0;

        for (int i = 0; i < 8; ++i) {
            value = (value << 8) | wire[pos++];
        }

        return true;
    };

    const auto read_string = [&](std::string& value) {
        std::uint8_t length{};

        if (!read_u8(length) ||
            length == 0 ||
            wire.size() - pos < length) {
            return false;
        }

        value.assign(
            reinterpret_cast<const char*>(
                wire.data() + pos),
            length);

        pos += length;
        return true;
    };

    std::uint8_t direction{};
    std::uint8_t boundary{};
    std::uint8_t port_high{};
    std::uint8_t port_low{};

    if (!read_string(b.issuer_key_id) ||
        !read_u64(b.circuit_id) ||
        !read_u8(direction) ||
        !read_u64(b.inventory_generation) ||
        !read_string(b.relay_id) ||
        !read_string(b.relay_instance_id) ||
        !read_u8(boundary) ||
        !read_string(b.boundary_id) ||
        !read_string(b.boundary_instance_id) ||
        !read_string(b.boundary_address) ||
        !read_u8(port_high) ||
        !read_u8(port_low) ||
        !read_u64(b.expires_at_unix_seconds)) {
        return false;
    }

    b.direction =
        static_cast<ExtensionGrantDirection>(direction);

    b.boundary =
        static_cast<NativeBoundary>(boundary);

    b.boundary_port =
        static_cast<std::uint16_t>(
            (static_cast<std::uint16_t>(port_high) << 8) |
            port_low);

    auto& sig = candidate.signature;

    const auto signature_size =
        sig.ed25519.size() + sig.ml_dsa_65.size();

    if (wire.size() - pos != signature_size) {
        return false;
    }

    std::copy_n(
        wire.begin() + pos,
        sig.ed25519.size(),
        sig.ed25519.begin());

    pos += sig.ed25519.size();

    std::copy_n(
        wire.begin() + pos,
        sig.ml_dsa_65.size(),
        sig.ml_dsa_65.begin());

    // Reject noncanonical or structurally invalid encodings.

    std::vector<std::uint8_t> canonical{};

    if (!encode_native_terminal_wire(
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

[[nodiscard]] inline bool verify_native_terminal_wire(
    std::span<const std::uint8_t> wire,
    const NativeTerminalTrustContext& trusted,
    std::uint64_t expected_circuit_id,
    ExtensionGrantDirection expected_direction,
    std::uint64_t now,
    SignedNativeTerminalAuthorization& output)
{
    SignedNativeTerminalAuthorization candidate{};

    if (!decode_native_terminal_wire(wire, candidate) ||
        !verify_native_terminal_authorization(
            candidate,
            trusted,
            expected_circuit_id,
            expected_direction,
            now)) {
        return false;
    }

    output = std::move(candidate);
    return true;
}

} // namespace aegis::control
