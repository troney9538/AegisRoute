#pragma once

#include <aegis/control/native_allocation_context.hpp>

#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

namespace aegis::control {

// The expected allocation and peer verification keys
// must come from independently authenticated state.

[[nodiscard]] inline bool encode_native_peer_proof(
    const ExtensionGrantV1& expected_allocation,
    std::span<const std::uint8_t> handshake_request,
    std::vector<std::uint8_t>& output)
{
    if (handshake_request.empty() ||
        handshake_request.size() > 65536) {
        return false;
    }

    std::vector<std::uint8_t> allocation{};

    if (!encode_native_allocation_context(
            expected_allocation, allocation)) {
        return false;
    }

    constexpr std::string_view domain{
        "AegisRoute/NativeInitiatorProof/v1"
    };

    std::vector<std::uint8_t> bytes(
        domain.begin(), domain.end());

    bytes.push_back(0);

    const auto append_length =
        [&bytes](std::size_t size) {
            const auto n =
                static_cast<std::uint32_t>(size);

            for (int shift = 24; shift >= 0; shift -= 8) {
                bytes.push_back(
                    static_cast<std::uint8_t>(
                        n >> shift));
            }
        };

    append_length(allocation.size());

    bytes.insert(
        bytes.end(),
        allocation.begin(),
        allocation.end());

    append_length(handshake_request.size());

    bytes.insert(
        bytes.end(),
        handshake_request.begin(),
        handshake_request.end());

    output = std::move(bytes);
    return true;
}

[[nodiscard]] inline bool sign_native_peer_proof(
    const ExtensionGrantV1& allocation,
    std::span<const std::uint8_t> handshake_request,
    const crypto::Ed25519PrivateKey& ed25519,
    const crypto::MlDsa65PrivateKey& ml_dsa,
    crypto::HybridSignature& signature)
{
    std::vector<std::uint8_t> bytes{};

    return encode_native_peer_proof(
               allocation, handshake_request, bytes) &&
           crypto::hybrid_sign(
               ed25519, ml_dsa, bytes, signature);
}

[[nodiscard]] inline bool verify_native_peer_proof(
    const ExtensionGrantV1& expected_allocation,
    std::span<const std::uint8_t> handshake_request,
    const crypto::HybridPublicKeys& trusted_peer_keys,
    const crypto::HybridSignature& signature,
    std::uint64_t now)
{
    if (now == 0 ||
        expected_allocation.expires_at_unix_seconds <= now ||
        expected_allocation.expires_at_unix_seconds - now > 60) {
        return false;
    }

    std::vector<std::uint8_t> bytes{};

    return encode_native_peer_proof(
               expected_allocation,
               handshake_request,
               bytes) &&
           crypto::hybrid_verify(
               trusted_peer_keys,
               bytes,
               signature);
}

} // namespace aegis::control
