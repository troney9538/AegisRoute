#pragma once

#include <aegis/control/native_allocation_wire.hpp>
#include <aegis/control/native_initiator_wire.hpp>
#include <aegis/control/native_handshake_wire.hpp>
#include <aegis/protocol/constants.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <span>
#include <utility>
#include <vector>

namespace aegis::control {

struct NativeAdmissionEnvelope {
    std::vector<std::uint8_t> allocation{};
    std::vector<std::uint8_t> initiator{};
    std::vector<std::uint8_t> handshake{};
};

inline constexpr std::array<std::uint8_t, 5>
    native_admission_magic{'A', 'G', 'N', 'A', 1};

// Independent admission framing limit.
// Transport integration must enforce its own cell limit.
inline constexpr std::size_t
    max_native_admission_size =
        aegis::protocol::max_payload_size;

[[nodiscard]] inline bool encode_native_admission(
    const NativeAdmissionEnvelope& envelope,
    std::vector<std::uint8_t>& output)
{
    if (envelope.allocation.empty() ||
        envelope.allocation.size() >
            max_native_allocation_wire_size ||
        envelope.initiator.empty() ||
        envelope.initiator.size() >
            max_native_initiator_wire_size ||
        envelope.handshake.empty() ||
        envelope.handshake.size() >
            max_native_admission_size) {
        return false;
    }

    std::vector<std::uint8_t> bytes(
        native_admission_magic.begin(),
        native_admission_magic.end());

    const auto append =
        [&bytes](const std::vector<std::uint8_t>& field) {
            const auto size =
                static_cast<std::uint32_t>(field.size());

            for (int shift = 24; shift >= 0; shift -= 8) {
                bytes.push_back(
                    static_cast<std::uint8_t>(
                        size >> shift));
            }

            bytes.insert(
                bytes.end(), field.begin(), field.end());
        };

    append(envelope.allocation);
    append(envelope.initiator);
    append(envelope.handshake);

    if (bytes.size() > max_native_admission_size) {
        return false;
    }

    output = std::move(bytes);
    return true;
}

[[nodiscard]] inline bool decode_native_admission(
    std::span<const std::uint8_t> bytes,
    NativeAdmissionEnvelope& output)
{
    if (bytes.size() < native_admission_magic.size() + 12 ||
        bytes.size() > max_native_admission_size ||
        !std::equal(
            native_admission_magic.begin(),
            native_admission_magic.end(),
            bytes.begin())) {
        return false;
    }

    std::size_t offset = native_admission_magic.size();

    const auto read =
        [&](std::vector<std::uint8_t>& field,
            std::size_t limit) {
            if (bytes.size() - offset < 4) {
                return false;
            }

            std::uint32_t size = 0;

            for (int i = 0; i < 4; ++i) {
                size = (size << 8) | bytes[offset++];
            }

            if (size == 0 ||
                size > limit ||
                size > bytes.size() - offset) {
                return false;
            }

            field.assign(
                bytes.begin() + offset,
                bytes.begin() + offset + size);

            offset += size;
            return true;
        };

    NativeAdmissionEnvelope candidate{};

    if (!read(candidate.allocation,
              max_native_allocation_wire_size) ||
        !read(candidate.initiator,
              max_native_initiator_wire_size) ||
        !read(candidate.handshake,
              max_native_admission_size) ||
        offset != bytes.size()) {
        return false;
    }

    output = std::move(candidate);
    return true;
}

// Verify all credentials before the caller consumes a
// persistent replay identifier or claims the handshake.
[[nodiscard]] inline bool verify_native_admission(
    const NativeAdmissionEnvelope& envelope,
    const NativeRelayTrustContext& trusted,
    std::string_view trusted_initiator_id,
    const crypto::HybridPublicKeys& trusted_initiator_keys,
    std::uint64_t circuit_id,
    std::uint64_t now)
{
    SignedNativeAllocationContext allocation{};

    if (!decode_signed_native_allocation(
            envelope.allocation, allocation) ||
        allocation.expected_binding.circuit_id != circuit_id ||
        !VerifiedNativeAllocationContext::verify(
            allocation, trusted, now)) {
        return false;
    }

    NativeInitiatorBinding initiator{};

    if (!decode_native_initiator_wire(
            envelope.initiator, initiator) ||
        !verify_native_initiator_binding(
            initiator,
            allocation.expected_binding,
            trusted,
            trusted_initiator_id,
            trusted_initiator_keys,
            now)) {
        return false;
    }

    NativeHandshakeEnvelope handshake{};

    return verify_native_handshake(
        envelope.handshake,
        allocation.expected_binding,
        trusted_initiator_keys,
        now,
        handshake);
}

} // namespace aegis::control
