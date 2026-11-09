#pragma once

#include <aegis/crypto/hkdf_sha256.hpp>
#include <aegis/crypto/x25519.hpp>

#include <cstdint>
#include <string_view>

namespace aegis::crypto {

using HopKey = HkdfSha256Key;

[[nodiscard]]
bool derive_hop_key(
    const X25519PrivateKey& local_private_key,
    const X25519PublicKey& peer_public_key,
    std::uint64_t circuit_id,
    std::string_view relay_id,
    HopKey& hop_key
);

} // namespace aegis::crypto
