#pragma once

#include <aegis/control/native_peer_proof.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <span>
#include <utility>
#include <vector>

namespace aegis::control {

inline constexpr std::array<std::uint8_t, 5>
    native_handshake_magic{'A', 'G', 'N', 'H', 1};

inline constexpr std::size_t
    max_native_handshake_request_size = 65536;

inline constexpr std::size_t
    native_handshake_signature_size =
        crypto::HybridSignature{}.ed25519.size() +
        crypto::HybridSignature{}.ml_dsa_65.size();

inline constexpr std::size_t
    max_native_handshake_wire_size =
        native_handshake_magic.size() + 4 +
        max_native_handshake_request_size +
        native_handshake_signature_size;

struct NativeHandshakeEnvelope {
    std::vector<std::uint8_t> request;
    crypto::HybridSignature signature{};
};

[[nodiscard]] inline bool encode_native_handshake(
    const NativeHandshakeEnvelope& envelope,
    std::vector<std::uint8_t>& output)
{
    if (envelope.request.empty() ||
        envelope.request.size() >
            max_native_handshake_request_size) {
        return false;
    }

    std::vector<std::uint8_t> bytes(
        native_handshake_magic.begin(),
        native_handshake_magic.end());

    const auto length =
        static_cast<std::uint32_t>(
            envelope.request.size());

    for (int shift = 24; shift >= 0; shift -= 8) {
        bytes.push_back(
            static_cast<std::uint8_t>(
                length >> shift));
    }

    bytes.insert(
        bytes.end(),
        envelope.request.begin(),
        envelope.request.end());

    bytes.insert(
        bytes.end(),
        envelope.signature.ed25519.begin(),
        envelope.signature.ed25519.end());

    bytes.insert(
        bytes.end(),
        envelope.signature.ml_dsa_65.begin(),
        envelope.signature.ml_dsa_65.end());

    output = std::move(bytes);
    return true;
}

[[nodiscard]] inline bool decode_native_handshake(
    std::span<const std::uint8_t> bytes,
    NativeHandshakeEnvelope& output)
{
    constexpr auto prefix =
        native_handshake_magic.size() + 4;

    if (bytes.size() <
            prefix + 1 + native_handshake_signature_size ||
        bytes.size() > max_native_handshake_wire_size ||
        !std::equal(
            native_handshake_magic.begin(),
            native_handshake_magic.end(),
            bytes.begin())) {
        return false;
    }

    std::uint32_t length = 0;

    for (std::size_t i =
             native_handshake_magic.size();
         i < prefix; ++i) {
        length = (length << 8) | bytes[i];
    }

    if (length == 0 ||
        length > max_native_handshake_request_size ||
        bytes.size() !=
            prefix + length +
                native_handshake_signature_size) {
        return false;
    }

    NativeHandshakeEnvelope candidate{};

    const auto request =
        bytes.subspan(prefix, length);

    candidate.request.assign(
        request.begin(), request.end());

    auto signatures =
        bytes.subspan(prefix + length);

    std::copy_n(
        signatures.begin(),
        candidate.signature.ed25519.size(),
        candidate.signature.ed25519.begin());

    signatures = signatures.subspan(
        candidate.signature.ed25519.size());

    std::copy_n(
        signatures.begin(),
        candidate.signature.ml_dsa_65.size(),
        candidate.signature.ml_dsa_65.begin());

    output = std::move(candidate);
    return true;
}

// Decoding is not authentication.
// The allocation and peer keys must originate from
// independently authenticated control-plane state.

[[nodiscard]] inline bool verify_native_handshake(
    std::span<const std::uint8_t> wire,
    const ExtensionGrantV1& expected_allocation,
    const crypto::HybridPublicKeys& trusted_peer_keys,
    std::uint64_t now,
    NativeHandshakeEnvelope& output)
{
    NativeHandshakeEnvelope candidate{};

    if (!decode_native_handshake(wire, candidate) ||
        !verify_native_peer_proof(
            expected_allocation,
            candidate.request,
            trusted_peer_keys,
            candidate.signature,
            now)) {
        return false;
    }

    output = std::move(candidate);
    return true;
}

} // namespace aegis::control
