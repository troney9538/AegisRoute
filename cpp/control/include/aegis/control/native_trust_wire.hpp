#pragma once

#include <aegis/control/native_signed_trust.hpp>

#include <algorithm>
#include <array>
#include <span>
#include <vector>

namespace aegis::control {

inline constexpr std::array<std::uint8_t, 5>
    native_trust_wire_magic{'A', 'G', 'T', 'S', 4};

inline constexpr std::size_t
    max_native_trust_wire_size = 16 * 1024 * 1024;

[[nodiscard]] inline bool encode_native_trust_wire(
    const SignedNativeTrustSnapshot& snapshot,
    std::vector<std::uint8_t>& output)
{
    std::vector<std::uint8_t> body{};

    if (!encode_native_trust_snapshot(snapshot, body))
        return false;

    std::vector<std::uint8_t> bytes(
        native_trust_wire_magic.begin(),
        native_trust_wire_magic.end());

    bytes.insert(bytes.end(), body.begin(), body.end());

    bytes.insert(
        bytes.end(),
        snapshot.signature.ed25519.begin(),
        snapshot.signature.ed25519.end());

    bytes.insert(
        bytes.end(),
        snapshot.signature.ml_dsa_65.begin(),
        snapshot.signature.ml_dsa_65.end());

    if (bytes.size() > max_native_trust_wire_size)
        return false;

    output = std::move(bytes);
    return true;
}

[[nodiscard]] inline bool decode_native_trust_wire(
    std::span<const std::uint8_t> wire,
    SignedNativeTrustSnapshot& output)
{
    constexpr std::string_view domain{
        "AegisRoute/NativeTrustSnapshot/v4"
    };

    if (wire.size() > max_native_trust_wire_size ||
        wire.size() <
            native_trust_wire_magic.size() +
            domain.size() + 1 ||
        !std::equal(
            native_trust_wire_magic.begin(),
            native_trust_wire_magic.end(),
            wire.begin())) {
        return false;
    }

    std::size_t offset = native_trust_wire_magic.size();

    if (!std::equal(
            domain.begin(), domain.end(),
            wire.begin() + offset)) {
        return false;
    }

    offset += domain.size();

    if (wire[offset++] != 0)
        return false;

    const auto number = [&](std::uint64_t& value) {
        if (wire.size() - offset < 8)
            return false;

        value = 0;

        for (int i = 0; i < 8; ++i)
            value = (value << 8) | wire[offset++];

        return true;
    };

    const auto text = [&](std::string& value) {
        std::uint64_t length{};

        if (!number(length) ||
            length == 0 ||
            length > 128 ||
            length > wire.size() - offset) {
            return false;
        }

        value.assign(
            wire.begin() + offset,
            wire.begin() + offset + length);

        offset += length;

        for (unsigned char c : value) {
            if (c < 33 || c > 126)
                return false;
        }

        return true;
    };

    const auto fixed = [&](auto& value) {
        if (value.size() > wire.size() - offset)
            return false;

        std::copy_n(
            wire.begin() + offset,
            value.size(),
            value.begin());

        offset += value.size();

        return true;
    };

    const auto keys =
        [&](crypto::HybridPublicKeys& value) {
            return fixed(value.ed25519) &&
                   fixed(value.ml_dsa_65);
        };

    const auto flag = [&](bool& value) {
        if (offset >= wire.size() ||
            wire[offset] > 1) {
            return false;
        }

        value = wire[offset++] == 1;
        return true;
    };

    SignedNativeTrustSnapshot candidate{};

    if (!number(candidate.sequence) ||
        !number(candidate.issued_at) ||
        !number(candidate.expires_at) ||
        !number(candidate.trust.inventory_generation) ||
        !text(candidate.trust.issuer_key_id) ||
        !text(candidate.trust.relay_id) ||
        !text(candidate.trust.relay_instance_id) ||
        !keys(candidate.trust.allocation_issuer_keys) ||
        !keys(candidate.trust.grant_issuer_keys)) {
        return false;
    }

    std::uint64_t count{};

    if (!number(count) || count > 4096)
        return false;

    std::string previous{};

    for (std::uint64_t i = 0; i < count; ++i) {
        NativeInitiatorCredential credential{};

        if (!text(credential.identity) ||
            (!previous.empty() &&
             credential.identity <= previous) ||
            !keys(credential.keys) ||
            !number(credential.inventory_generation) ||
            !number(credential.expires_at) ||
            !flag(credential.revoked) ||
            !flag(credential.circuit_initiation_allowed)) {
            return false;
        }

        previous = credential.identity;

        if (!candidate.credentials.emplace(
                previous,
                std::move(credential)).second) {
            return false;
        }
    }

    std::uint64_t boundary_count{};

    if (!number(boundary_count) || boundary_count > 2)
        return false;

    std::uint64_t previous_role{};

    for (std::uint64_t i = 0; i < boundary_count; ++i) {
        NativeBoundaryCredential boundary{};
        std::uint64_t role{};
        std::uint64_t port{};

        if (!number(role) ||
            role <= previous_role ||
            (role != static_cast<std::uint64_t>(
                         NativeBoundary::edge) &&
             role != static_cast<std::uint64_t>(
                         NativeBoundary::exit)) ||
            !text(boundary.identity) ||
            !text(boundary.instance_id) ||
            !text(boundary.address) ||
            !keys(boundary.identity_keys) ||
            !number(port) ||
            port == 0 ||
            port > 65535 ||
            !number(boundary.inventory_generation) ||
            !number(boundary.expires_at) ||
            !flag(boundary.revoked)) {
            return false;
        }

        bool has_alternate{};

        if (!flag(has_alternate))
            return false;

        if (has_alternate) {
            std::uint64_t alternate_port{};

            if (!text(boundary.alternate_address) ||
                !number(alternate_port) ||
                alternate_port == 0 ||
                alternate_port > 65535) {
                return false;
            }

            boundary.alternate_port =
                static_cast<std::uint16_t>(
                    alternate_port);
        }

        previous_role = role;
        boundary.boundary = static_cast<NativeBoundary>(role);
        boundary.port = static_cast<std::uint16_t>(port);

        if (!candidate.boundaries.emplace(
                boundary.boundary,
                std::move(boundary)).second) {
            return false;
        }
    }

    if (!fixed(candidate.signature.ed25519) ||
        !fixed(candidate.signature.ml_dsa_65) ||
        offset != wire.size()) {
        return false;
    }

    // Require one canonical representation.
    std::vector<std::uint8_t> canonical{};

    if (!encode_native_trust_wire(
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

[[nodiscard]] inline bool install_native_trust_wire(
    NativeTrustResolver& resolver,
    std::span<const std::uint8_t> wire,
    const crypto::HybridPublicKeys& pinned_authority,
    std::string_view expected_relay,
    std::string_view expected_instance,
    std::uint64_t expected_generation,
    std::uint64_t now)
{
    SignedNativeTrustSnapshot snapshot{};

    return decode_native_trust_wire(wire, snapshot) &&
        install_signed_native_trust(
            resolver,
            snapshot,
            pinned_authority,
            expected_relay,
            expected_instance,
            expected_generation,
            now);
}

} // namespace aegis::control
