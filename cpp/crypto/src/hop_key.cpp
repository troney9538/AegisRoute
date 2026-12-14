#include <aegis/crypto/hop_key.hpp>

#include <span>

#include <array>
#include <cstdint>
#include <string_view>
#include <utility>
#include <vector>

namespace aegis::crypto {
namespace {

constexpr std::string_view hop_key_label{
    "AegisRoute/v1/hop-key"
};

[[nodiscard]]
std::array<std::uint8_t, 8> encode_u64_be(
    std::uint64_t value
)
{
    std::array<std::uint8_t, 8> bytes{};

    for (std::size_t index = 0; index < bytes.size(); ++index) {
        const auto shift =
            static_cast<unsigned int>(
                (bytes.size() - 1U - index) * 8U
            );

        bytes[index] =
            static_cast<std::uint8_t>(
                (value >> shift) & 0xffU
            );
    }

    return bytes;
}

} // namespace

bool derive_hop_key(
    const X25519PrivateKey& local_private_key,
    const X25519PublicKey& peer_public_key,
    std::uint64_t circuit_id,
    std::string_view relay_id,
    HopKey& hop_key
)
{
    if (relay_id.empty()) {
        return false;
    }

    X25519SharedSecret shared_secret{};

    if (!x25519_derive_shared_secret(
            local_private_key,
            peer_public_key,
            shared_secret
        )) {
        return false;
    }

    const auto circuit_bytes =
        encode_u64_be(circuit_id);

    std::vector<std::uint8_t> info;

    info.reserve(
        hop_key_label.size() +
        circuit_bytes.size() +
        relay_id.size()
    );

    for (const char character : hop_key_label) {
        info.push_back(
            static_cast<std::uint8_t>(character)
        );
    }

    info.insert(
        info.end(),
        circuit_bytes.begin(),
        circuit_bytes.end()
    );

    for (const char character : relay_id) {
        info.push_back(
            static_cast<std::uint8_t>(character)
        );
    }

    // For this first integration layer, the protocol context is
    // domain-separated through HKDF info. Circuit-specific salt
    // construction will be introduced with circuit establishment.
    constexpr std::array<std::uint8_t, 0> salt{};

    HopKey candidate{};

    if (!hkdf_sha256_derive_key(
            std::span<const std::uint8_t>{
                shared_secret.data(),
                shared_secret.size()
            },
            salt,
            info,
            candidate
        )) {
        return false;
    }

    hop_key = std::move(candidate);
    return true;
}

} // namespace aegis::crypto
