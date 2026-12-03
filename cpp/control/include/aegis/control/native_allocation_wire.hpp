#pragma once

#include <aegis/control/native_allocation_context.hpp>

#include <algorithm>
#include <array>
#include <span>
#include <utility>
#include <vector>

namespace aegis::control {

inline constexpr std::array<std::uint8_t, 5>
    native_allocation_wire_magic{
        'A', 'G', 'A', 'C', 1
    };

inline constexpr std::size_t
    max_native_allocation_wire_size =
        native_allocation_wire_magic.size() +
        max_extension_grant_body_size +
        crypto::HybridSignature{}.ed25519.size() +
        crypto::HybridSignature{}.ml_dsa_65.size();

[[nodiscard]] inline bool
encode_signed_native_allocation(
    const SignedNativeAllocationContext& context,
    std::vector<std::uint8_t>& output)
{
    SignedExtensionGrantV1 carrier{};
    carrier.grant = context.expected_binding;
    carrier.signature = context.signature;

    std::vector<std::uint8_t> body{};

    // Reuse canonical field serialization only.
    // Allocation signatures retain their own domain.
    if (!encode_signed_extension_grant_v1(
            carrier, body)) {
        return false;
    }

    std::vector<std::uint8_t> bytes(
        native_allocation_wire_magic.begin(),
        native_allocation_wire_magic.end());

    bytes.insert(bytes.end(), body.begin(), body.end());

    if (bytes.size() > max_native_allocation_wire_size) {
        return false;
    }

    output = std::move(bytes);
    return true;
}

[[nodiscard]] inline bool
decode_signed_native_allocation(
    std::span<const std::uint8_t> bytes,
    SignedNativeAllocationContext& output)
{
    if (bytes.size() <= native_allocation_wire_magic.size() ||
        bytes.size() > max_native_allocation_wire_size) {
        return false;
    }

    if (!std::equal(
            native_allocation_wire_magic.begin(),
            native_allocation_wire_magic.end(),
            bytes.begin())) {
        return false;
    }

    SignedExtensionGrantV1 carrier{};

    if (!decode_signed_extension_grant_v1(
            bytes.subspan(
                native_allocation_wire_magic.size()),
            carrier)) {
        return false;
    }

    SignedNativeAllocationContext candidate{};
    candidate.expected_binding = std::move(carrier.grant);
    candidate.signature = std::move(carrier.signature);

    output = std::move(candidate);
    return true;
}

// Decoding alone never establishes authorization.
[[nodiscard]] inline
std::optional<VerifiedNativeAllocationContext>
verify_native_allocation_wire(
    std::span<const std::uint8_t> bytes,
    const NativeRelayTrustContext& trusted,
    std::uint64_t now)
{
    SignedNativeAllocationContext decoded{};

    if (!decode_signed_native_allocation(
            bytes, decoded)) {
        return std::nullopt;
    }

    return VerifiedNativeAllocationContext::verify(
        decoded, trusted, now);
}

} // namespace aegis::control
