#pragma once

#include <aegis/control/native_boundary_relay_driver.hpp>
#include <aegis/control/native_boundary_relay_proof.hpp>
#include <aegis/crypto/x25519.hpp>
#include <aegis/crypto/ml_kem_768.hpp>

#include <openssl/rand.h>
#include <algorithm>
#include <array>
#include <span>
#include <vector>

namespace aegis::control {

namespace boundary_exchange {

using Bytes = std::vector<std::uint8_t>;
using Challenge = NativeBoundaryChallenge;

inline constexpr std::array<std::uint8_t, 5>
    relay_prefix{'A', 'G', 'B', 1, 1};

inline constexpr std::array<std::uint8_t, 5>
    boundary_prefix{'A', 'G', 'B', 1, 2};

inline constexpr std::size_t relay_hello_size =
    5 + 32 +
    crypto::x25519_key_size +
    crypto::ml_kem_768_public_key_size;

inline constexpr std::size_t boundary_unsigned_size =
    5 + 32 +
    crypto::x25519_key_size +
    crypto::ml_kem_768_ciphertext_size;

inline constexpr std::size_t signature_size =
    crypto::Ed25519Signature{}.size() +
    crypto::MlDsa65Signature{}.size();

inline constexpr std::size_t boundary_hello_size =
    boundary_unsigned_size + signature_size;

template<class T>
inline void append(Bytes& output, const T& input)
{
    output.insert(
        output.end(),
        input.begin(),
        input.end());
}

template<class T>
[[nodiscard]]
inline bool extract(
    std::span<const std::uint8_t> input,
    std::size_t& offset,
    T& output)
{
    if (offset > input.size() ||
        output.size() > input.size() - offset)
        return false;

    std::copy_n(
        input.begin() + offset,
        output.size(),
        output.begin());

    offset += output.size();
    return true;
}

template<class T>
[[nodiscard]]
inline bool nonzero(const T& value)
{
    return std::any_of(
        value.begin(), value.end(),
        [](auto byte) { return byte != 0; });
}

[[nodiscard]]
inline bool fresh_challenge(Challenge& output)
{
    return RAND_bytes(
               output.data(),
               static_cast<int>(output.size())) == 1 &&
           nonzero(output);
}

[[nodiscard]]
inline Bytes encode_signature(
    const crypto::HybridSignature& signature)
{
    Bytes output{};
    output.reserve(signature_size);

    append(output, signature.ed25519);
    append(output, signature.ml_dsa_65);

    return output;
}

[[nodiscard]]
inline bool decode_signature(
    std::span<const std::uint8_t> input,
    crypto::HybridSignature& output)
{
    if (input.size() != signature_size)
        return false;

    crypto::HybridSignature candidate{};
    std::size_t offset = 0;

    if (!extract(input, offset, candidate.ed25519) ||
        !extract(input, offset, candidate.ml_dsa_65) ||
        offset != input.size())
        return false;

    output = std::move(candidate);
    return true;
}

struct RelayHello {
    Challenge challenge{};
    crypto::X25519PublicKey classical{};
    crypto::MlKem768PublicKey pq{};
};

struct BoundaryHello {
    Challenge challenge{};
    crypto::X25519PublicKey classical{};
    crypto::MlKem768Ciphertext ciphertext{};
    crypto::HybridSignature signature{};
};

[[nodiscard]]
inline bool encode_relay_hello(
    const RelayHello& hello,
    Bytes& output)
{
    if (!nonzero(hello.challenge) ||
        !nonzero(hello.classical) ||
        !nonzero(hello.pq))
        return false;

    Bytes candidate{};
    candidate.reserve(relay_hello_size);

    append(candidate, relay_prefix);
    append(candidate, hello.challenge);
    append(candidate, hello.classical);
    append(candidate, hello.pq);

    output = std::move(candidate);
    return true;
}

[[nodiscard]]
inline bool decode_relay_hello(
    std::span<const std::uint8_t> input,
    RelayHello& output)
{
    if (input.size() != relay_hello_size ||
        !std::equal(
            relay_prefix.begin(),
            relay_prefix.end(),
            input.begin()))
        return false;

    RelayHello candidate{};
    std::size_t offset = relay_prefix.size();

    if (!extract(input, offset, candidate.challenge) ||
        !extract(input, offset, candidate.classical) ||
        !extract(input, offset, candidate.pq) ||
        !nonzero(candidate.challenge) ||
        !nonzero(candidate.classical) ||
        !nonzero(candidate.pq) ||
        offset != input.size())
        return false;

    output = std::move(candidate);
    return true;
}

[[nodiscard]]
inline bool encode_boundary_unsigned(
    const BoundaryHello& hello,
    Bytes& output)
{
    if (!nonzero(hello.challenge) ||
        !nonzero(hello.classical) ||
        !nonzero(hello.ciphertext))
        return false;

    Bytes candidate{};
    candidate.reserve(boundary_unsigned_size);

    append(candidate, boundary_prefix);
    append(candidate, hello.challenge);
    append(candidate, hello.classical);
    append(candidate, hello.ciphertext);

    output = std::move(candidate);
    return true;
}

[[nodiscard]]
inline bool encode_boundary_hello(
    const BoundaryHello& hello,
    Bytes& output)
{
    Bytes candidate{};

    if (!encode_boundary_unsigned(hello, candidate))
        return false;

    append(candidate, encode_signature(hello.signature));

    output = std::move(candidate);
    return true;
}

[[nodiscard]]
inline bool decode_boundary_hello(
    std::span<const std::uint8_t> input,
    BoundaryHello& output)
{
    if (input.size() != boundary_hello_size ||
        !std::equal(
            boundary_prefix.begin(),
            boundary_prefix.end(),
            input.begin()))
        return false;

    BoundaryHello candidate{};
    std::size_t offset = boundary_prefix.size();

    if (!extract(input, offset, candidate.challenge) ||
        !extract(input, offset, candidate.classical) ||
        !extract(input, offset, candidate.ciphertext) ||
        offset != boundary_unsigned_size ||
        !nonzero(candidate.challenge) ||
        !nonzero(candidate.classical) ||
        !nonzero(candidate.ciphertext) ||
        !decode_signature(
            input.subspan(offset),
            candidate.signature))
        return false;

    output = std::move(candidate);
    return true;
}

// The transcript contains the canonical relay hello
// and unsigned boundary hello. Both challenges and
// all ephemeral public material are authenticated.
//
// Signatures are excluded to avoid circular signing.

[[nodiscard]]
inline bool make_transcript(
    std::span<const std::uint8_t> relay,
    const BoundaryHello& boundary,
    Bytes& output)
{
    RelayHello parsed{};
    Bytes unsigned_boundary{};

    if (!decode_relay_hello(relay, parsed) ||
        !encode_boundary_unsigned(
            boundary, unsigned_boundary) ||
        parsed.challenge == boundary.challenge)
        return false;

    constexpr std::string_view domain{
        "AegisRoute/NativeBoundaryHybridExchange/v1"
    };

    Bytes candidate(
        domain.begin(), domain.end());

    candidate.push_back(0);

    append(candidate, relay);
    append(candidate, unsigned_boundary);

    output = std::move(candidate);
    return true;
}

} // namespace boundary_exchange

// Owns fresh ephemeral relay keys for exactly one
// handshake. Private keys are never serialized.

class NativeBoundaryRelayHybridExchange final {
public:
    using Bytes = boundary_exchange::Bytes;
    using Challenge = NativeBoundaryChallenge;

    NativeBoundaryRelayHybridExchange() = default;

    NativeBoundaryRelayHybridExchange(
        const NativeBoundaryRelayHybridExchange&) = delete;

    NativeBoundaryRelayHybridExchange& operator=(
        const NativeBoundaryRelayHybridExchange&) = delete;

    ~NativeBoundaryRelayHybridExchange()
    {
        clear();
    }

    [[nodiscard]]
    bool begin(
        const Challenge& challenge,
        Bytes& output)
    {
        if (started_ || consumed_)
            return false;

        started_ = true;

        try {
            if (!crypto::x25519_generate_key_pair(classical_) ||
                !crypto::ml_kem_768_generate_key_pair(pq_)) {
                clear();
                return false;
            }

            boundary_exchange::RelayHello hello{
                challenge,
                classical_.public_key,
                pq_.public_key
            };

            if (!boundary_exchange::encode_relay_hello(
                    hello, hello_)) {
                clear();
                return false;
            }

            output = hello_;
            return true;

        } catch (...) {
            clear();
            return false;
        }
    }

    [[nodiscard]]
    bool finish(
        const NativeBoundaryRelayHandshakeParameters& parameters,
        const Challenge& challenge,
        std::span<const std::uint8_t> sent_hello,
        std::span<const std::uint8_t> received_hello,
        const crypto::Ed25519PrivateKey& relay_ed25519,
        const crypto::MlDsa65PrivateKey& relay_ml_dsa,
        std::uint64_t now,
        NativeBoundaryRelayExchange& output)
    {
        if (!started_ || consumed_)
            return false;

        consumed_ = true;

        // Clear ephemeral keys on every exit path.
        struct Cleanup {
            NativeBoundaryRelayHybridExchange& owner;
            ~Cleanup() { owner.clear(); }
        } cleanup{*this};

        try {
            using namespace boundary_exchange;

            RelayHello relay{};
            BoundaryHello boundary{};

            if (sent_hello.size() != hello_.size() ||
                !std::equal(
                    hello_.begin(),
                    hello_.end(),
                    sent_hello.begin()) ||
                !decode_relay_hello(sent_hello, relay) ||
                relay.challenge != challenge ||
                !decode_boundary_hello(
                    received_hello, boundary))
                return false;

            NativeBoundaryRelayExchange candidate{};

            if (!make_transcript(
                    sent_hello,
                    boundary,
                    candidate.transcript))
                return false;

            // Authenticate the boundary before using
            // its ephemeral key or KEM ciphertext.

            if (!verify_native_boundary_peer_proof(
                    parameters.authorization,
                    parameters.trusted,
                    parameters.circuit_id,
                    parameters.direction,
                    parameters.boundary_keys,
                    challenge,
                    candidate.transcript,
                    boundary.signature,
                    now))
                return false;

            if (!crypto::x25519_derive_shared_secret(
                    classical_.private_key,
                    boundary.classical,
                    candidate.classical) ||
                !crypto::ml_kem_768_decapsulate(
                    pq_.private_key,
                    boundary.ciphertext,
                    candidate.pq))
                return false;

            crypto::HybridSignature relay_signature{};

            // The relay proves its identity using the
            // challenge generated by the boundary.

            if (!sign_native_boundary_relay_proof(
                    parameters.authorization.binding,
                    boundary.challenge,
                    candidate.transcript,
                    relay_ed25519,
                    relay_ml_dsa,
                    relay_signature))
                return false;

            candidate.boundary_signature =
                boundary.signature;

            candidate.relay_identity_proof =
                encode_signature(relay_signature);

            output = std::move(candidate);
            return true;

        } catch (...) {
            return false;
        }
    }

private:
    void clear() noexcept
    {
        OPENSSL_cleanse(
            classical_.private_key.data(),
            classical_.private_key.size());

        OPENSSL_cleanse(
            pq_.private_key.data(),
            pq_.private_key.size());

        consumed_ = true;
    }

    crypto::X25519KeyPair classical_{};
    crypto::MlKem768KeyPair pq_{};

    Bytes hello_{};

    bool started_{false};
    bool consumed_{false};
};

// Receiving boundary's pending cryptographic exchange.
// This is not an activated application session.

struct NativeBoundaryPendingExchange {
    NativeBoundaryChallenge relay_challenge{};
    NativeBoundaryChallenge boundary_challenge{};

    boundary_exchange::Bytes transcript{};

    crypto::X25519SharedSecret classical{};
    crypto::MlKem768SharedSecret pq{};
};

[[nodiscard]]
inline bool prepare_native_boundary_response(
    const SignedNativeTerminalAuthorization& authorization,
    const NativeTerminalTrustContext& trusted,
    std::uint64_t expected_circuit_id,
    ExtensionGrantDirection expected_direction,
    std::span<const std::uint8_t> relay_hello,
    const crypto::Ed25519PrivateKey& boundary_ed25519,
    const crypto::MlDsa65PrivateKey& boundary_ml_dsa,
    std::uint64_t now,
    NativeBoundaryPendingExchange& pending,
    boundary_exchange::Bytes& response)
{
    using namespace boundary_exchange;

    try {
        if (!verify_native_terminal_authorization(
                authorization,
                trusted,
                expected_circuit_id,
                expected_direction,
                now))
            return false;

        RelayHello relay{};

        if (!decode_relay_hello(relay_hello, relay))
            return false;

        crypto::X25519KeyPair ephemeral{};
        BoundaryHello boundary{};
        NativeBoundaryPendingExchange candidate{};

        if (!fresh_challenge(boundary.challenge) ||
            !crypto::x25519_generate_key_pair(ephemeral))
            return false;

        boundary.classical = ephemeral.public_key;

        if (!crypto::x25519_derive_shared_secret(
                ephemeral.private_key,
                relay.classical,
                candidate.classical) ||
            !crypto::ml_kem_768_encapsulate(
                relay.pq,
                boundary.ciphertext,
                candidate.pq))
            return false;

        candidate.relay_challenge = relay.challenge;
        candidate.boundary_challenge = boundary.challenge;

        if (!make_transcript(
                relay_hello,
                boundary,
                candidate.transcript) ||
            !sign_native_boundary_peer_proof(
                authorization.binding,
                relay.challenge,
                candidate.transcript,
                boundary_ed25519,
                boundary_ml_dsa,
                boundary.signature))
            return false;

        Bytes encoded{};

        if (!encode_boundary_hello(boundary, encoded))
            return false;

        pending = std::move(candidate);
        response = std::move(encoded);

        return true;

    } catch (...) {
        return false;
    }
}


// Single-use receiving peer authentication.
// Owns pending secrets until relay identity verification
// succeeds or the handshake is abandoned.

class NativeBoundaryPeerAuthentication final {
public:
    using Clock = std::chrono::steady_clock;
    using Bytes = boundary_exchange::Bytes;

    NativeBoundaryPeerAuthentication() = default;

    NativeBoundaryPeerAuthentication(
        const NativeBoundaryPeerAuthentication&) = delete;

    NativeBoundaryPeerAuthentication& operator=(
        const NativeBoundaryPeerAuthentication&) = delete;

    ~NativeBoundaryPeerAuthentication()
    {
        close();
    }

    [[nodiscard]]
    bool begin(
        const SignedNativeTerminalAuthorization& authorization,
        const NativeTerminalTrustContext& trusted,
        std::uint64_t circuit_id,
        ExtensionGrantDirection direction,
        std::span<const std::uint8_t> relay_hello,
        const crypto::Ed25519PrivateKey& boundary_ed25519,
        const crypto::MlDsa65PrivateKey& boundary_ml_dsa,
        std::uint64_t now,
        Bytes& response)
    {
        if (used_)
            return false;

        used_ = true;
        deadline_ = Clock::now() +
            std::chrono::seconds{10};

        try {
            if (!prepare_native_boundary_response(
                    authorization,
                    trusted,
                    circuit_id,
                    direction,
                    relay_hello,
                    boundary_ed25519,
                    boundary_ml_dsa,
                    now,
                    pending_,
                    response)) {
                close();
                return false;
            }

            authorization_ = authorization;
            circuit_id_ = circuit_id;
            direction_ = direction;

            active_ = true;
            return true;

        } catch (...) {
            close();
            return false;
        }
    }

    [[nodiscard]]
    bool authenticate_relay(
        const NativeTerminalTrustContext& current_trust,
        const crypto::HybridPublicKeys& trusted_relay_keys,
        const crypto::HybridPublicKeys& trusted_boundary_keys,
        std::span<const std::uint8_t> relay_proof,
        std::uint64_t now,
        NativeBoundaryTrafficKeys& output,
        crypto::HybridTranscriptHash* verified_hash = nullptr)
    {
        if (!active_)
            return false;

        active_ = false;

        struct Cleanup {
            NativeBoundaryPeerAuthentication& owner;
            ~Cleanup() { owner.close(); }
        } cleanup{*this};

        try {
            if (Clock::now() >= deadline_ ||
                trusted_relay_keys.ed25519 ==
                    trusted_boundary_keys.ed25519 ||
                trusted_relay_keys.ml_dsa_65 ==
                    trusted_boundary_keys.ml_dsa_65)
                return false;

            crypto::HybridSignature signature{};

            if (!boundary_exchange::decode_signature(
                    relay_proof, signature))
                return false;

            if (!verify_native_boundary_relay_proof(
                    authorization_,
                    current_trust,
                    circuit_id_,
                    direction_,
                    trusted_relay_keys,
                    pending_.boundary_challenge,
                    pending_.transcript,
                    signature,
                    now))
                return false;

            crypto::HybridTranscriptHash hash{};

            if (!compute_native_boundary_transcript_hash(
                    authorization_.binding,
                    pending_.relay_challenge,
                    pending_.transcript,
                    hash))
                return false;

            NativeBoundaryTrafficKeys candidate{};

            if (!derive_native_boundary_traffic_keys(
                    pending_.classical,
                    pending_.pq,
                    hash,
                    candidate))
                return false;

            if (Clock::now() >= deadline_)
                return false;

            output = std::move(candidate);

            if (verified_hash)
                *verified_hash = hash;

            return true;

        } catch (...) {
            return false;
        }
    }

    void close() noexcept
    {
        active_ = false;
        used_ = true;

        OPENSSL_cleanse(
            pending_.classical.data(),
            pending_.classical.size());

        OPENSSL_cleanse(
            pending_.pq.data(),
            pending_.pq.size());

        OPENSSL_cleanse(
            pending_.relay_challenge.data(),
            pending_.relay_challenge.size());

        OPENSSL_cleanse(
            pending_.boundary_challenge.data(),
            pending_.boundary_challenge.size());

        pending_.transcript.clear();
    }

private:
    NativeBoundaryPendingExchange pending_{};
    SignedNativeTerminalAuthorization authorization_{};

    std::uint64_t circuit_id_{};
    ExtensionGrantDirection direction_{};

    Clock::time_point deadline_{};

    bool active_{false};
    bool used_{false};
};


} // namespace aegis::control
