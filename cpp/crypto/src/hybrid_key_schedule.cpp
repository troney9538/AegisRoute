#include <aegis/crypto/hybrid_key_schedule.hpp>

#include <array>
#include <cstdint>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace aegis::crypto {
namespace {

constexpr std::string_view schedule_label_v1{
    "AegisRoute/v1/hybrid-key-schedule"
};

constexpr std::string_view schedule_label_v2{
    "AegisRoute/v2/hybrid-key-schedule"
};

constexpr std::string_view forward_label{
    "client-to-relay"
};

constexpr std::string_view reverse_label{
    "relay-to-client"
};

[[nodiscard]]
std::array<std::uint8_t, 8> encode_u64_be(
    std::uint64_t value
)
{
    std::array<std::uint8_t, 8> result{};

    for (std::size_t index = 0; index < result.size(); ++index) {
        const auto shift = static_cast<unsigned int>(
            (result.size() - 1U - index) * 8U
        );

        result[index] = static_cast<std::uint8_t>(
            (value >> shift) & 0xffU
        );
    }

    return result;
}

void append_label(
    std::vector<std::uint8_t>& destination,
    std::string_view label
)
{
    for (const char character : label) {
        destination.push_back(
            static_cast<std::uint8_t>(character)
        );
    }
}

} // namespace

static bool derive_traffic_keys_for_domain(
    const X25519SharedSecret& x25519_secret,
    const MlKem768SharedSecret& ml_kem_secret,
    const HybridTranscriptHash& transcript_hash,
    std::uint64_t circuit_id,
    std::string_view relay_id,
    HybridTrafficKeys& traffic_keys,
    std::string_view schedule_label
)
{
    if (circuit_id == 0 || relay_id.empty() ||
        relay_id.size() > 65535U) {
        return false;
    }

    // Both inputs are mandatory and have fixed lengths.
    // This temporary buffer is cleansed on destruction.
    SecureBuffer<
        x25519_shared_secret_size +
        ml_kem_768_shared_secret_size
    > combined_secret{};

    for (std::size_t index = 0;
         index < x25519_secret.size();
         ++index) {
        combined_secret.data()[index] =
            x25519_secret.data()[index];
    }

    for (std::size_t index = 0;
         index < ml_kem_secret.size();
         ++index) {
        combined_secret.data()[
            x25519_secret.size() + index
        ] = ml_kem_secret.data()[index];
    }

    const auto circuit_bytes = encode_u64_be(circuit_id);

    const std::array<std::uint8_t, 2> relay_length{
        static_cast<std::uint8_t>(
            (relay_id.size() >> 8U) & 0xffU
        ),
        static_cast<std::uint8_t>(
            relay_id.size() & 0xffU
        )
    };

    std::vector<std::uint8_t> context{};

    context.reserve(
        schedule_label.size() +
        circuit_bytes.size() +
        relay_length.size() +
        relay_id.size() +
        transcript_hash.size()
    );

    append_label(context, schedule_label);

    context.insert(
        context.end(),
        circuit_bytes.begin(),
        circuit_bytes.end()
    );

    context.insert(
        context.end(),
        relay_length.begin(),
        relay_length.end()
    );

    append_label(context, relay_id);

    context.insert(
        context.end(),
        transcript_hash.begin(),
        transcript_hash.end()
    );

    // Transcript binding is part of the HKDF context.
    // The transcript hash is also used as the HKDF salt.
    const std::span<const std::uint8_t> salt{
        transcript_hash
    };

    const std::span<const std::uint8_t> ikm{
        combined_secret.data(),
        combined_secret.size()
    };

    auto forward_info = context;
    append_label(forward_info, forward_label);

    auto reverse_info = context;
    append_label(reverse_info, reverse_label);

    HybridTrafficKeys candidate{};

    if (!hkdf_sha256_derive_key(
            ikm,
            salt,
            forward_info,
            candidate.forward_key
        )) {
        return false;
    }

    if (!hkdf_sha256_derive_key(
            ikm,
            salt,
            reverse_info,
            candidate.reverse_key
        )) {
        return false;
    }

    traffic_keys = std::move(candidate);
    return true;
}

bool derive_hybrid_traffic_keys(
    const X25519SharedSecret& x25519_secret,
    const MlKem768SharedSecret& ml_kem_secret,
    const HybridTranscriptHash& transcript_hash,
    std::uint64_t circuit_id,
    std::string_view relay_id,
    HybridTrafficKeys& traffic_keys
)
{
    return derive_traffic_keys_for_domain(
        x25519_secret,
        ml_kem_secret,
        transcript_hash,
        circuit_id,
        relay_id,
        traffic_keys,
        schedule_label_v1
    );
}

bool derive_hybrid_traffic_keys_v2(
    const X25519SharedSecret& x25519_secret,
    const MlKem768SharedSecret& ml_kem_secret,
    const HybridTranscriptHash& transcript_hash,
    std::uint64_t circuit_id,
    std::string_view relay_id,
    HybridTrafficKeys& traffic_keys
)
{
    // Match the Version 2 canonical transcript relay-ID rules.
    if (relay_id.empty() || relay_id.size() > 32U) {
        return false;
    }

    for (const unsigned char character : relay_id) {
        const bool allowed =
            (character >= 'a' && character <= 'z') ||
            (character >= 'A' && character <= 'Z') ||
            (character >= '0' && character <= '9') ||
            character == '-' ||
            character == '_';

        if (!allowed) {
            return false;
        }
    }

    return derive_traffic_keys_for_domain(
        x25519_secret,
        ml_kem_secret,
        transcript_hash,
        circuit_id,
        relay_id,
        traffic_keys,
        schedule_label_v2
    );
}

} // namespace aegis::crypto
