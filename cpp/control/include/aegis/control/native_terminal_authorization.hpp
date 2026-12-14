#pragma once

#include <aegis/control/native_allocation_context.hpp>

#include <arpa/inet.h>

#include <cstdint>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

namespace aegis::control {

enum class NativeBoundary : std::uint8_t {
    edge = 1,
    exit = 2
};

struct NativeTerminalBinding {
    std::string issuer_key_id{};
    std::uint64_t circuit_id{};
    ExtensionGrantDirection direction{};
    std::uint64_t inventory_generation{};

    std::string relay_id{};
    std::string relay_instance_id{};

    NativeBoundary boundary{};
    std::string boundary_id{};
    std::string boundary_instance_id{};
    std::string boundary_address{};
    std::uint16_t boundary_port{};

    std::uint64_t expires_at_unix_seconds{};

    // Compare every binding field, including future
    // fields added to this structure.
    bool operator==(
        const NativeTerminalBinding&) const = default;

};

struct SignedNativeTerminalAuthorization {
    NativeTerminalBinding binding{};
    crypto::HybridSignature signature{};
};

struct NativeTerminalTrustContext {
    NativeRelayTrustContext relay{};
    NativeBoundary boundary{};
    std::string boundary_id{};
    std::string boundary_instance_id{};
    std::string boundary_address{};
    std::uint16_t boundary_port{};
};

[[nodiscard]] inline bool encode_native_terminal_binding(
    const NativeTerminalBinding& binding,
    std::vector<std::uint8_t>& output)
{
    const auto valid_id = [](std::string_view value) {
        if (value.empty() || value.size() > 128) {
            return false;
        }

        for (unsigned char ch : value) {
            if (ch < 33 || ch > 126) {
                return false;
            }
        }

        return true;
    };

    in_addr ipv4{};
    in6_addr ipv6{};

    if (!valid_id(binding.issuer_key_id) ||
        !valid_id(binding.relay_id) ||
        !valid_id(binding.relay_instance_id) ||
        !valid_id(binding.boundary_id) ||
        !valid_id(binding.boundary_instance_id) ||
        binding.relay_id == binding.boundary_id ||
        binding.circuit_id == 0 ||
        binding.inventory_generation == 0 ||
        binding.expires_at_unix_seconds == 0 ||
        binding.boundary_port == 0 ||
        binding.boundary_address.empty() ||
        binding.boundary_address.size() > 45 ||
        binding.boundary_address.find('\0') !=
            std::string::npos ||
        (inet_pton(
            AF_INET,
            binding.boundary_address.c_str(),
            &ipv4) != 1 &&
         inet_pton(
            AF_INET6,
            binding.boundary_address.c_str(),
            &ipv6) != 1)) {
        return false;
    }

    // Boundary selection is direction-specific.
    // No permanent terminal relay identity is assigned.

    if (!(
        (binding.direction ==
            ExtensionGrantDirection::outbound &&
         binding.boundary == NativeBoundary::exit) ||
        (binding.direction ==
            ExtensionGrantDirection::return_path &&
         binding.boundary == NativeBoundary::edge))) {
        return false;
    }

    constexpr std::string_view domain{
        "AegisRoute/NativeTerminalAuthorization/v1"
    };

    std::vector<std::uint8_t> bytes(
        domain.begin(), domain.end());

    bytes.push_back(0);

    const auto append_u64 = [&](std::uint64_t value) {
        for (int shift = 56; shift >= 0; shift -= 8) {
            bytes.push_back(
                static_cast<std::uint8_t>(value >> shift));
        }
    };

    const auto append_string = [&](std::string_view value) {
        bytes.push_back(
            static_cast<std::uint8_t>(value.size()));
        bytes.insert(bytes.end(), value.begin(), value.end());
    };

    append_string(binding.issuer_key_id);
    append_u64(binding.circuit_id);

    bytes.push_back(
        static_cast<std::uint8_t>(binding.direction));

    append_u64(binding.inventory_generation);

    append_string(binding.relay_id);
    append_string(binding.relay_instance_id);

    bytes.push_back(
        static_cast<std::uint8_t>(binding.boundary));

    append_string(binding.boundary_id);
    append_string(binding.boundary_instance_id);
    append_string(binding.boundary_address);

    bytes.push_back(
        static_cast<std::uint8_t>(
            binding.boundary_port >> 8));

    bytes.push_back(
        static_cast<std::uint8_t>(
            binding.boundary_port));

    append_u64(binding.expires_at_unix_seconds);

    output = std::move(bytes);
    return true;
}

[[nodiscard]] inline bool sign_native_terminal_authorization(
    const NativeTerminalBinding& binding,
    const crypto::Ed25519PrivateKey& ed25519,
    const crypto::MlDsa65PrivateKey& ml_dsa,
    SignedNativeTerminalAuthorization& output)
{
    std::vector<std::uint8_t> bytes{};

    if (!encode_native_terminal_binding(binding, bytes)) {
        return false;
    }

    SignedNativeTerminalAuthorization candidate{};
    candidate.binding = binding;

    if (!crypto::hybrid_sign(
            ed25519,
            ml_dsa,
            bytes,
            candidate.signature)) {
        return false;
    }

    output = std::move(candidate);
    return true;
}

[[nodiscard]] inline bool verify_native_terminal_authorization(
    const SignedNativeTerminalAuthorization& authorization,
    const NativeTerminalTrustContext& trusted,
    std::uint64_t expected_circuit_id,
    ExtensionGrantDirection expected_direction,
    std::uint64_t now)
{
    const auto& binding = authorization.binding;

    if (now == 0 ||
        expected_circuit_id == 0 ||
        trusted.relay.inventory_generation == 0 ||
        binding.circuit_id != expected_circuit_id ||
        binding.direction != expected_direction ||
        binding.issuer_key_id !=
            trusted.relay.issuer_key_id ||
        binding.inventory_generation !=
            trusted.relay.inventory_generation ||
        binding.relay_id != trusted.relay.relay_id ||
        binding.relay_instance_id !=
            trusted.relay.relay_instance_id ||
        binding.boundary != trusted.boundary ||
        binding.boundary_id != trusted.boundary_id ||
        binding.boundary_instance_id !=
            trusted.boundary_instance_id ||
        binding.boundary_address !=
            trusted.boundary_address ||
        binding.boundary_port != trusted.boundary_port ||
        binding.expires_at_unix_seconds <= now ||
        binding.expires_at_unix_seconds - now > 60) {
        return false;
    }

    std::vector<std::uint8_t> bytes{};

    return encode_native_terminal_binding(
               binding, bytes) &&
           crypto::hybrid_verify(
               trusted.relay.allocation_issuer_keys,
               bytes,
               authorization.signature);
}

} // namespace aegis::control
