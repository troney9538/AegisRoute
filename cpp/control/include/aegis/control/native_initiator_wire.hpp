#pragma once

#include <aegis/control/native_initiator_binding.hpp>
#include <aegis/control/native_allocation_wire.hpp>

#include <algorithm>
#include <array>
#include <span>
#include <utility>
#include <vector>

namespace aegis::control {

inline constexpr std::array<std::uint8_t, 5>
    native_initiator_wire_magic{
        'A', 'G', 'I', 'B', 1
    };

inline constexpr std::size_t
    max_native_initiator_wire_size =
        native_initiator_wire_magic.size() +
        4 +
        max_native_allocation_wire_size +
        1 + 128 +
        crypto::HybridPublicKeys{}.ed25519.size() +
        crypto::HybridPublicKeys{}.ml_dsa_65.size();

[[nodiscard]] inline bool encode_native_initiator_wire(
    const NativeInitiatorBinding& binding,
    std::vector<std::uint8_t>& output)
{
    std::vector<std::uint8_t> canonical{};

    if (!encode_native_initiator_binding(
            binding, canonical)) {
        return false;
    }

    // Reuse allocation field serialization only.
    // The signature belongs to the initiator-binding domain.
    SignedNativeAllocationContext carrier{};
    carrier.expected_binding = binding.allocation;
    carrier.signature = binding.signature;

    std::vector<std::uint8_t> allocation{};

    if (!encode_signed_native_allocation(
            carrier, allocation)) {
        return false;
    }

    std::vector<std::uint8_t> bytes(
        native_initiator_wire_magic.begin(),
        native_initiator_wire_magic.end());

    const auto size =
        static_cast<std::uint32_t>(allocation.size());

    for (int shift = 24; shift >= 0; shift -= 8) {
        bytes.push_back(
            static_cast<std::uint8_t>(size >> shift));
    }

    bytes.insert(
        bytes.end(),
        allocation.begin(),
        allocation.end());

    bytes.push_back(
        static_cast<std::uint8_t>(
            binding.initiator_id.size()));

    bytes.insert(
        bytes.end(),
        binding.initiator_id.begin(),
        binding.initiator_id.end());

    bytes.insert(
        bytes.end(),
        binding.initiator_keys.ed25519.begin(),
        binding.initiator_keys.ed25519.end());

    bytes.insert(
        bytes.end(),
        binding.initiator_keys.ml_dsa_65.begin(),
        binding.initiator_keys.ml_dsa_65.end());

    if (bytes.size() > max_native_initiator_wire_size) {
        return false;
    }

    output = std::move(bytes);
    return true;
}

[[nodiscard]] inline bool decode_native_initiator_wire(
    std::span<const std::uint8_t> bytes,
    NativeInitiatorBinding& output)
{
    constexpr auto prefix =
        native_initiator_wire_magic.size();

    if (bytes.size() < prefix + 4 ||
        bytes.size() > max_native_initiator_wire_size ||
        !std::equal(
            native_initiator_wire_magic.begin(),
            native_initiator_wire_magic.end(),
            bytes.begin())) {
        return false;
    }

    std::size_t offset = prefix;
    std::uint32_t allocation_size = 0;

    for (int i = 0; i < 4; ++i) {
        allocation_size =
            (allocation_size << 8) | bytes[offset++];
    }

    if (allocation_size == 0 ||
        allocation_size > max_native_allocation_wire_size ||
        allocation_size > bytes.size() - offset) {
        return false;
    }

    SignedNativeAllocationContext carrier{};

    if (!decode_signed_native_allocation(
            bytes.subspan(offset, allocation_size),
            carrier)) {
        return false;
    }

    offset += allocation_size;

    if (offset >= bytes.size()) {
        return false;
    }

    const std::size_t id_size = bytes[offset++];

    NativeInitiatorBinding candidate{};

    const auto classical_size =
        candidate.initiator_keys.ed25519.size();

    const auto pq_size =
        candidate.initiator_keys.ml_dsa_65.size();

    if (id_size == 0 ||
        id_size > 128 ||
        bytes.size() - offset !=
            id_size + classical_size + pq_size) {
        return false;
    }

    candidate.allocation =
        std::move(carrier.expected_binding);

    candidate.signature =
        std::move(carrier.signature);

    candidate.initiator_id.assign(
        bytes.begin() + offset,
        bytes.begin() + offset + id_size);

    offset += id_size;

    std::copy_n(
        bytes.begin() + offset,
        classical_size,
        candidate.initiator_keys.ed25519.begin());

    offset += classical_size;

    std::copy_n(
        bytes.begin() + offset,
        pq_size,
        candidate.initiator_keys.ml_dsa_65.begin());

    std::vector<std::uint8_t> canonical{};

    if (!encode_native_initiator_binding(
            candidate, canonical)) {
        return false;
    }

    output = std::move(candidate);
    return true;
}

} // namespace aegis::control
