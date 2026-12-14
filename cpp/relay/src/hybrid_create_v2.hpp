#pragma once

#include "circuit_state.hpp"

#include <aegis/crypto/hybrid_signature.hpp>
#include <aegis/crypto/hybrid_transcript.hpp>
#include <aegis/protocol/circuit_create_v2.hpp>
#include <aegis/protocol/circuit_created_v2.hpp>
#include <aegis/protocol/constants.hpp>

#include <algorithm>
#include <chrono>
#include <string_view>
#include <utility>

namespace aegis::relay {

[[nodiscard]] inline bool prepare_hybrid_create_v2(
    const protocol::CircuitCreateV2Payload& request,
    common::CircuitId circuit_id,
    common::SequenceNumber sequence,
    std::string_view relay_id,
    const crypto::Ed25519PrivateKey& ed25519_key,
    const crypto::MlDsa65PrivateKey& ml_dsa_key,
    CircuitState& state,
    protocol::CircuitCreatedV2Payload& reply)
{
    using namespace crypto;
    using Sender = HybridConfirmationSender;

    X25519KeyPair ephemeral{};
    X25519SharedSecret x25519_secret{};
    MlKem768SharedSecret kem_secret{};
    protocol::CircuitCreatedV2Payload candidate_reply{};
    if (!x25519_generate_key_pair(ephemeral) ||
        !x25519_derive_shared_secret(
            ephemeral.private_key, request.client_x25519_public_key,
            x25519_secret) ||
        !ml_kem_768_encapsulate(
            request.client_ml_kem_768_public_key,
            candidate_reply.ml_kem_768_ciphertext, kem_secret)) {
        return false;
    }

    candidate_reply.relay_x25519_public_key = ephemeral.public_key;
    const HybridHandshakeTranscript transcript{
        protocol::hybrid_protocol_version,
        circuit_id,
        relay_id,
        request.client_x25519_public_key,
        ephemeral.public_key,
        request.client_ml_kem_768_public_key,
        candidate_reply.ml_kem_768_ciphertext
    };

    HybridTranscriptHash hash{};
    HybridSignature signature{};
    HybridTrafficKeys traffic_keys{};
    HkdfSha256Key confirmation_key{};
    if (!compute_hybrid_transcript_hash_v2(transcript, hash) ||
        !hybrid_sign(ed25519_key, ml_dsa_key, hash, signature) ||
        !derive_hybrid_traffic_keys_v2(
            x25519_secret, kem_secret, hash, circuit_id, relay_id, traffic_keys) ||
        !derive_hybrid_confirmation_key_v2(
            x25519_secret, kem_secret, hash, confirmation_key)) {
        return false;
    }

    CircuitState candidate_state{};
    candidate_state.circuit_id = circuit_id;
    auto& pending = candidate_state.pending_hybrid.emplace();
    const std::span<const std::uint8_t, 32> key_bytes{
        confirmation_key.data(), confirmation_key.size()};
    if (!make_hybrid_confirmation_v2(
            key_bytes, hash, Sender::relay, candidate_reply.relay_confirmation) ||
        !make_hybrid_confirmation_v2(
            key_bytes, hash, Sender::client, pending.expected_client_tag) ||
        !make_hybrid_confirmation_v2(
            key_bytes, hash, Sender::relay_acknowledgment, pending.acknowledgment) ||
        !candidate_state.transition_handshake(HandshakeState::hybrid_handshake_pending) ||
        !candidate_state.transition_handshake(HandshakeState::relay_identity_verified) ||
        !candidate_state.transition_handshake(HandshakeState::key_confirmation_pending)) {
        return false;
    }

    static_assert(sizeof(candidate_state.hop_key) == hkdf_sha256_key_size);
    std::copy_n(traffic_keys.forward_key.data(), traffic_keys.forward_key.size(),
                candidate_state.hop_key.data());

    pending.sequence = sequence;
    pending.expires_at = PendingHybridConfirmation::Clock::now() +
        std::chrono::seconds(10);
    candidate_reply.ed25519_signature = signature.ed25519;
    candidate_reply.ml_dsa_65_signature = signature.ml_dsa_65;

    state = std::move(candidate_state);
    reply = candidate_reply;
    return true;
}

} // namespace aegis::relay
