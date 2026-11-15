#pragma once

#include <aegis/crypto/secure_buffer.hpp>

#include <array>
#include <cstddef>
#include <cstdint>

namespace aegis::crypto {

inline constexpr std::size_t ml_kem_768_public_key_size{1184};
inline constexpr std::size_t ml_kem_768_private_key_size{2400};
inline constexpr std::size_t ml_kem_768_ciphertext_size{1088};
inline constexpr std::size_t ml_kem_768_shared_secret_size{32};

using MlKem768PublicKey =
    std::array<std::uint8_t, ml_kem_768_public_key_size>;

using MlKem768PrivateKey =
    SecureBuffer<ml_kem_768_private_key_size>;

using MlKem768Ciphertext =
    std::array<std::uint8_t, ml_kem_768_ciphertext_size>;

using MlKem768SharedSecret =
    SecureBuffer<ml_kem_768_shared_secret_size>;

struct MlKem768KeyPair
{
    MlKem768PrivateKey private_key{};
    MlKem768PublicKey public_key{};
};

[[nodiscard]]
bool ml_kem_768_generate_key_pair(
    MlKem768KeyPair& key_pair
);

[[nodiscard]]
bool ml_kem_768_encapsulate(
    const MlKem768PublicKey& public_key,
    MlKem768Ciphertext& ciphertext,
    MlKem768SharedSecret& shared_secret
);

[[nodiscard]]
bool ml_kem_768_decapsulate(
    const MlKem768PrivateKey& private_key,
    const MlKem768Ciphertext& ciphertext,
    MlKem768SharedSecret& shared_secret
);

} // namespace aegis::crypto
