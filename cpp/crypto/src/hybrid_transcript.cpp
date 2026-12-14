#include <aegis/crypto/hybrid_transcript.hpp>

#include <openssl/evp.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string_view>
#include <vector>

namespace aegis::crypto {
namespace {

constexpr std::string_view transcript_domain_v1{
    "AegisRoute/v1/hybrid-handshake-transcript"
};

constexpr std::string_view transcript_domain_v2{
    "AegisRoute/v2/hybrid-handshake-transcript"
};

[[nodiscard]]
bool valid_relay_id(std::string_view id)
{
    if (id.empty() || id.size() > 32U) {
        return false;
    }

    for (const unsigned char character : id) {
        const bool uppercase =
            character >= 'A' && character <= 'Z';

        const bool lowercase =
            character >= 'a' && character <= 'z';

        const bool digit =
            character >= '0' && character <= '9';

        if (!uppercase && !lowercase && !digit &&
            character != '-' && character != '_') {
            return false;
        }
    }

    return true;
}

void append_uint64(
    std::vector<std::uint8_t>& output,
    std::uint64_t value
)
{
    for (int shift = 56; shift >= 0; shift -= 8) {
        output.push_back(
            static_cast<std::uint8_t>(value >> shift)
        );
    }
}

template <std::size_t Size>
void append_array(
    std::vector<std::uint8_t>& output,
    const std::array<std::uint8_t, Size>& value
)
{
    output.insert(
        output.end(),
        value.begin(),
        value.end()
    );
}

} // namespace

static bool compute_transcript_hash_for_version(
    const HybridHandshakeTranscript& transcript,
    HybridTranscriptHash& transcript_hash,
    std::uint8_t required_version,
    std::string_view transcript_domain
)
{
    if (transcript.protocol_version != required_version ||
        transcript.circuit_id == 0U ||
        !valid_relay_id(transcript.relay_id)) {
        return false;
    }

    std::vector<std::uint8_t> encoded{};

    encoded.reserve(
        transcript_domain.size() +
        1U +
        8U +
        1U +
        transcript.relay_id.size() +
        transcript.client_x25519_public_key.size() +
        transcript.relay_x25519_public_key.size() +
        transcript.ml_kem_public_key.size() +
        transcript.ml_kem_ciphertext.size()
    );

    for (const unsigned char character : transcript_domain) {
        encoded.push_back(character);
    }

    encoded.push_back(transcript.protocol_version);

    append_uint64(encoded, transcript.circuit_id);

    encoded.push_back(
        static_cast<std::uint8_t>(transcript.relay_id.size())
    );

    for (const unsigned char character : transcript.relay_id) {
        encoded.push_back(character);
    }

    append_array(
        encoded,
        transcript.client_x25519_public_key
    );

    append_array(
        encoded,
        transcript.relay_x25519_public_key
    );

    append_array(
        encoded,
        transcript.ml_kem_public_key
    );

    append_array(
        encoded,
        transcript.ml_kem_ciphertext
    );

    using DigestContext = std::unique_ptr<
        EVP_MD_CTX,
        decltype(&EVP_MD_CTX_free)
    >;

    DigestContext context(
        EVP_MD_CTX_new(),
        EVP_MD_CTX_free
    );

    if (!context) {
        return false;
    }

    HybridTranscriptHash candidate{};

    unsigned int digest_length{0};

    if (EVP_DigestInit_ex(
            context.get(),
            EVP_sha256(),
            nullptr
        ) != 1 ||
        EVP_DigestUpdate(
            context.get(),
            encoded.data(),
            encoded.size()
        ) != 1 ||
        EVP_DigestFinal_ex(
            context.get(),
            candidate.data(),
            &digest_length
        ) != 1 ||
        digest_length != candidate.size()) {
        return false;
    }

    transcript_hash = candidate;

    return true;
}

bool compute_hybrid_transcript_hash(
    const HybridHandshakeTranscript& transcript,
    HybridTranscriptHash& transcript_hash
)
{
    return compute_transcript_hash_for_version(
        transcript,
        transcript_hash,
        1U,
        transcript_domain_v1
    );
}

bool compute_hybrid_transcript_hash_v2(
    const HybridHandshakeTranscript& transcript,
    HybridTranscriptHash& transcript_hash
)
{
    return compute_transcript_hash_for_version(
        transcript,
        transcript_hash,
        2U,
        transcript_domain_v2
    );
}

} // namespace aegis::crypto
