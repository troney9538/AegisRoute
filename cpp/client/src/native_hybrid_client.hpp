#pragma once

#include <aegis/crypto/hybrid_confirmation_v2.hpp>
#include <aegis/crypto/hybrid_signature.hpp>
#include <aegis/crypto/hybrid_transcript.hpp>
#include <aegis/crypto/hop_key.hpp>
#include <aegis/crypto/x25519.hpp>
#include <aegis/crypto/ml_kem_768.hpp>
#include <aegis/protocol/cell.hpp>
#include <aegis/protocol/circuit_create_v2.hpp>
#include <aegis/protocol/circuit_created_v2.hpp>
#include <aegis/protocol/constants.hpp>

#include <algorithm>
#include <functional>
#include <iostream>
#include <span>
#include <string>
#include <vector>

namespace aegis::client {

using NativeAdmissionEncoder = std::function<bool(
    const std::string&,
    common::CircuitId,
    std::span<const std::uint8_t>,
    std::vector<std::uint8_t>&)>;

// Shared with the actual client. Public keys must come from independent
// authenticated Trust. Native callers must supply an admission encoder.
template <typename ExchangeCell>
[[nodiscard]]
bool establish_hybrid_hop_with_trusted_keys(
    const std::string& relay_id,
    aegis::common::CircuitId circuit_id,
    aegis::common::SequenceNumber sequence,
    const aegis::crypto::HybridPublicKeys& trusted,
    const ExchangeCell& exchange_cell,
    aegis::crypto::HopKey& hop_key,
    const NativeAdmissionEncoder& native_admission = {})
{
    using namespace aegis::crypto;
    using namespace aegis::protocol;
    using Sender = HybridConfirmationSender;

    if (circuit_id == 0 || sequence == 0 ||
        relay_id.empty() || relay_id.size() > 32 ||
        relay_id.find_first_not_of(
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
            != std::string::npos)
        return false;

    const auto exchange = [&](MessageType request_type, MessageType reply_type,
                              std::span<const std::uint8_t> payload,
                              Cell& reply) {
        Cell request{};
        request.header.protocol_version = hybrid_protocol_version;
        request.header.message_type = request_type;
        request.header.circuit_id = circuit_id;
        request.header.sequence_number = sequence;
        request.payload.assign(payload.begin(), payload.end());
        return exchange_cell(request, reply) &&
            reply.header.protocol_version == hybrid_protocol_version &&
            reply.header.message_type == reply_type &&
            reply.header.circuit_id == circuit_id &&
            reply.header.sequence_number == sequence;
    };

    X25519KeyPair x25519{};
    MlKem768KeyPair kem{};
    if (!x25519_generate_key_pair(x25519) ||
        !ml_kem_768_generate_key_pair(kem)) {
        return false;
    }

    const CircuitCreateV2Payload create{x25519.public_key, kem.public_key};
    const auto request_bytes = serialize_circuit_create_v2(create);

    std::vector<std::uint8_t> admission_payload{};

    if (native_admission) {
        if (!native_admission(
                relay_id,
                circuit_id,
                request_bytes,
                admission_payload) ||
            admission_payload.empty() ||
            admission_payload.size() > 65536) {
            return false;
        }
    }

    const std::span<const std::uint8_t> create_payload =
        native_admission
            ? std::span<const std::uint8_t>{admission_payload}
            : std::span<const std::uint8_t>{request_bytes};

    Cell created{};
    CircuitCreatedV2Payload reply{};
    if (!exchange(MessageType::circuit_create, MessageType::circuit_created,
                  create_payload, created) ||
        !deserialize_circuit_created_v2(created.payload, reply)) {
        return false;
    }

    const HybridHandshakeTranscript transcript{
        hybrid_protocol_version, circuit_id, relay_id,
        x25519.public_key, reply.relay_x25519_public_key,
        kem.public_key, reply.ml_kem_768_ciphertext
    };
    const HybridSignature signature{reply.ed25519_signature, reply.ml_dsa_65_signature};
    HybridTranscriptHash hash{};
    X25519SharedSecret x25519_secret{};
    MlKem768SharedSecret kem_secret{};
    HkdfSha256Key confirmation_key{};
    if (!compute_hybrid_transcript_hash_v2(transcript, hash) ||
        !hybrid_verify(trusted, hash, signature) ||
        !x25519_derive_shared_secret(
            x25519.private_key, reply.relay_x25519_public_key, x25519_secret) ||
        !ml_kem_768_decapsulate(
            kem.private_key, reply.ml_kem_768_ciphertext, kem_secret) ||
        !derive_hybrid_confirmation_key_v2(
            x25519_secret, kem_secret, hash, confirmation_key)) {
        return false;
    }

    const std::span<const std::uint8_t, 32> key_bytes{
        confirmation_key.data(), confirmation_key.size()};
    HybridConfirmationTagV2 client_tag{};
    HybridTrafficKeys traffic_keys{};
    if (!verify_hybrid_confirmation_v2(
            key_bytes, hash, Sender::relay, reply.relay_confirmation) ||
        !make_hybrid_confirmation_v2(key_bytes, hash, Sender::client, client_tag) ||
        !derive_hybrid_traffic_keys_v2(
            x25519_secret, kem_secret, hash, circuit_id, relay_id, traffic_keys)) {
        return false;
    }

    Cell confirmed{};
    HybridConfirmationTagV2 acknowledgment{};
    if (!exchange(MessageType::circuit_confirm, MessageType::circuit_confirmed,
                  client_tag, confirmed) ||
        confirmed.payload.size() != acknowledgment.size()) {
        return false;
    }
    std::copy(confirmed.payload.begin(), confirmed.payload.end(), acknowledgment.begin());
    if (!verify_hybrid_confirmation_v2(
            key_bytes, hash, Sender::relay_acknowledgment, acknowledgment)) {
        return false;
    }

    static_assert(sizeof(HopKey) == hkdf_sha256_key_size);
    std::copy_n(traffic_keys.forward_key.data(), traffic_keys.forward_key.size(),
                hop_key.data());
    std::cout << relay_id << ": hybrid circuit " << circuit_id << " confirmed\n";
    return true;
}

} // namespace aegis::client
