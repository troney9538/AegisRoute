#pragma once

#include <aegis/crypto/secure_buffer.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace aegis::crypto {

inline constexpr std::size_t hkdf_sha256_key_size{32};

using HkdfSha256Key =
    SecureBuffer<hkdf_sha256_key_size>;

[[nodiscard]]
bool hkdf_sha256_derive_key(
    std::span<const std::uint8_t> input_key_material,
    std::span<const std::uint8_t> salt,
    std::span<const std::uint8_t> info,
    HkdfSha256Key& derived_key
);

} // namespace aegis::crypto
