#pragma once

#include <aegis/control/health_report_message.hpp>
#include <aegis/crypto/hybrid_signature.hpp>

#include <arpa/inet.h>

#include <array>
#include <span>
#include <algorithm>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace aegis::control {

enum class ExtensionGrantDirection : std::uint8_t {
    outbound = 1,
    return_path = 2,
};

struct ExtensionGrantV1 {
    std::string issuer_key_id{};
    std::uint64_t circuit_id{0};
    ExtensionGrantDirection direction{};
    std::uint64_t inventory_generation{0};
    std::string relay_id{};
    std::string relay_instance_id{};
    std::string next_relay_id{};
    std::string next_relay_instance_id{};
    std::string next_address{};
    std::uint16_t next_port{0};
    std::uint64_t expires_at_unix_seconds{0};

    // Zero preserves the existing V1 compatibility format.
    // Native mapped grants authenticate a distinct downstream ID.
    std::uint64_t next_circuit_id{0};

    [[nodiscard]] std::uint64_t
    downstream_circuit_id() const noexcept
    {
        return next_circuit_id == 0
            ? circuit_id : next_circuit_id;
    }
};

[[nodiscard]] inline bool encode_extension_grant_v1(
    const ExtensionGrantV1& grant,
    std::vector<std::uint8_t>& output)
{
    if (grant.circuit_id == 0 ||
        grant.next_circuit_id == grant.circuit_id ||
        grant.inventory_generation == 0 ||
        grant.next_port == 0 || grant.expires_at_unix_seconds == 0 ||
        grant.relay_id == grant.next_relay_id ||
        (grant.direction != ExtensionGrantDirection::outbound &&
         grant.direction != ExtensionGrantDirection::return_path) ||
        grant.next_address.size() >= INET6_ADDRSTRLEN ||
        grant.next_address.find('\0') != std::string::npos) {
        return false;
    }

    std::array<std::uint8_t, 16> address{};
    std::uint8_t family{4};
    std::size_t address_size{4};
    if (::inet_pton(AF_INET, grant.next_address.c_str(), address.data()) != 1) {
        if (::inet_pton(AF_INET6, grant.next_address.c_str(), address.data()) != 1) {
            return false;
        }
        family = 6;
        address_size = address.size();
    }

    std::vector<std::uint8_t> bytes{};
    const auto append_field = [&](std::string_view field) {
        return !field.empty() && field.size() <= 128 &&
            field.find('\0') == std::string_view::npos &&
            detail::append_string(bytes, field);
    };
    if (!append_field(
            grant.next_circuit_id == 0
                ? "AegisRoute/ExtensionGrant/v1"
                : "AegisRoute/ExtensionGrant/v2") ||
        !append_field(grant.issuer_key_id) ||
        !append_field(grant.relay_id) ||
        !append_field(grant.relay_instance_id) ||
        !append_field(grant.next_relay_id) ||
        !append_field(grant.next_relay_instance_id)) {
        return false;
    }

    detail::append_u64(bytes, grant.circuit_id);

    if (grant.next_circuit_id != 0)
        detail::append_u64(bytes, grant.next_circuit_id);
    bytes.push_back(static_cast<std::uint8_t>(grant.direction));
    detail::append_u64(bytes, grant.inventory_generation);
    bytes.push_back(family);
    bytes.insert(bytes.end(), address.begin(), address.begin() + address_size);
    detail::append_u32(bytes, grant.next_port);
    detail::append_u64(bytes, grant.expires_at_unix_seconds);
    output = std::move(bytes);
    return true;
}

[[nodiscard]] inline bool decode_extension_grant_v1(
    std::span<const std::uint8_t> bytes,
    ExtensionGrantV1& output)
{
    const auto original = bytes;
    const auto read_number = [&bytes](auto& value) {
        if (bytes.size() < sizeof(value)) {
            return false;
        }
        value = 0;
        for (const auto byte : bytes.first(sizeof(value))) {
            value = static_cast<decltype(+value)>((value << 8U) | byte);
        }
        bytes = bytes.subspan(sizeof(value));
        return true;
    };
    const auto read_field = [&bytes, &read_number](std::string& field) {
        std::uint32_t length{};
        if (!read_number(length) || length == 0 || length > 128 ||
            length > bytes.size()) {
            return false;
        }
        field.assign(reinterpret_cast<const char*>(bytes.data()), length);
        bytes = bytes.subspan(length);
        return true;
    };

    ExtensionGrantV1 candidate{};
    std::string domain{};
    if (!read_field(domain) ||
        (domain != "AegisRoute/ExtensionGrant/v1" &&
         domain != "AegisRoute/ExtensionGrant/v2") ||
        !read_field(candidate.issuer_key_id) ||
        !read_field(candidate.relay_id) ||
        !read_field(candidate.relay_instance_id) ||
        !read_field(candidate.next_relay_id) ||
        !read_field(candidate.next_relay_instance_id) ||
        !read_number(candidate.circuit_id) ||
        (domain == "AegisRoute/ExtensionGrant/v2" &&
         (!read_number(candidate.next_circuit_id) ||
          candidate.next_circuit_id == 0)) ||
        bytes.empty()) {
        return false;
    }

    candidate.direction = static_cast<ExtensionGrantDirection>(bytes.front());
    bytes = bytes.subspan(1);
    if (!read_number(candidate.inventory_generation) || bytes.empty()) {
        return false;
    }

    const auto family = bytes.front();
    bytes = bytes.subspan(1);
    if (family != 4 && family != 6) {
        return false;
    }

    const std::size_t address_size = family == 4 ? 4 : 16;
    std::array<char, INET6_ADDRSTRLEN> address{};
    if (bytes.size() < address_size ||
        ::inet_ntop(family == 4 ? AF_INET : AF_INET6, bytes.data(),
                    address.data(), address.size()) == nullptr) {
        return false;
    }
    candidate.next_address = address.data();
    bytes = bytes.subspan(address_size);

    std::uint32_t port{};
    if (!read_number(port) || port == 0 || port > 65535 ||
        !read_number(candidate.expires_at_unix_seconds) || !bytes.empty()) {
        return false;
    }
    candidate.next_port = static_cast<std::uint16_t>(port);

    std::vector<std::uint8_t> canonical{};
    if (!encode_extension_grant_v1(candidate, canonical) ||
        canonical.size() != original.size() ||
        !std::equal(canonical.begin(), canonical.end(), original.begin())) {
        return false;
    }

    output = std::move(candidate);
    return true;
}

[[nodiscard]] inline bool sign_extension_grant_v1(
    const ExtensionGrantV1& grant,
    const crypto::Ed25519PrivateKey& ed25519,
    const crypto::MlDsa65PrivateKey& ml_dsa,
    crypto::HybridSignature& signature)
{
    std::vector<std::uint8_t> bytes{};
    crypto::HybridSignature candidate{};
    if (!encode_extension_grant_v1(grant, bytes) ||
        !crypto::hybrid_sign(ed25519, ml_dsa, bytes, candidate)) {
        return false;
    }

    signature = std::move(candidate);
    return true;
}

[[nodiscard]] inline bool verify_extension_grant_v1(
    const ExtensionGrantV1& grant,
    const crypto::HybridSignature& signature,
    const crypto::HybridPublicKeys& pinned_issuer_keys,
    std::uint64_t now_unix_seconds)
{
    if (now_unix_seconds >= grant.expires_at_unix_seconds) {
        return false;
    }

    std::vector<std::uint8_t> bytes{};
    return encode_extension_grant_v1(grant, bytes) &&
        crypto::hybrid_verify(pinned_issuer_keys, bytes, signature);
}

// The caller supplies the expected binding from trusted local state.
// The signed grant supplies the expiry, which is checked against now.
[[nodiscard]] inline bool verify_extension_grant_binding_v1(
    const ExtensionGrantV1& grant,
    const crypto::HybridSignature& signature,
    const crypto::HybridPublicKeys& pinned_issuer_keys,
    const ExtensionGrantV1& expected_binding,
    std::uint64_t now_unix_seconds)
{
    if (now_unix_seconds >= grant.expires_at_unix_seconds) {
        return false;
    }

    auto expected = expected_binding;
    expected.expires_at_unix_seconds = grant.expires_at_unix_seconds;

    std::vector<std::uint8_t> actual_bytes{};
    std::vector<std::uint8_t> expected_bytes{};
    return encode_extension_grant_v1(grant, actual_bytes) &&
        encode_extension_grant_v1(expected, expected_bytes) &&
        actual_bytes == expected_bytes &&
        crypto::hybrid_verify(pinned_issuer_keys, actual_bytes, signature);
}

struct SignedExtensionGrantV1 {
    ExtensionGrantV1 grant{};
    crypto::HybridSignature signature{};
};

// The signature components have fixed widths. The preceding bytes
// contain exactly one canonical grant.
inline constexpr std::size_t max_extension_grant_body_size{1024};

[[nodiscard]] inline bool encode_signed_extension_grant_v1(
    const SignedExtensionGrantV1& signed_grant,
    std::vector<std::uint8_t>& output)
{
    std::vector<std::uint8_t> bytes{};
    if (!encode_extension_grant_v1(signed_grant.grant, bytes) ||
        bytes.size() > max_extension_grant_body_size) {
        return false;
    }

    const auto& [ed25519, ml_dsa] = signed_grant.signature;
    bytes.insert(bytes.end(), ed25519.begin(), ed25519.end());
    bytes.insert(bytes.end(), ml_dsa.begin(), ml_dsa.end());
    output = std::move(bytes);
    return true;
}

[[nodiscard]] inline bool decode_signed_extension_grant_v1(
    std::span<const std::uint8_t> bytes,
    SignedExtensionGrantV1& output)
{
    SignedExtensionGrantV1 candidate{};
    auto& [ed25519, ml_dsa] = candidate.signature;
    const auto signature_size = ed25519.size() + ml_dsa.size();
    if (bytes.size() <= signature_size ||
        bytes.size() - signature_size > max_extension_grant_body_size) {
        return false;
    }

    const auto body_size = bytes.size() - signature_size;
    if (!decode_extension_grant_v1(bytes.first(body_size), candidate.grant)) {
        return false;
    }

    const auto signature = bytes.last(signature_size);
    std::copy_n(signature.begin(), ed25519.size(), ed25519.begin());
    std::copy_n(signature.begin() + ed25519.size(), ml_dsa.size(), ml_dsa.begin());
    output = std::move(candidate);
    return true;
}

} // namespace aegis::control
