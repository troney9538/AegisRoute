#pragma once

#include "native_hybrid_client.hpp"
#include "native_credential_client_flow.hpp"
#include "../../relay/src/hybrid_create_v2.hpp"
#include <aegis/protocol/encrypted_retirement.hpp>

#include <memory>
#include <set>

namespace aegis::client::hybrid_flow_fixture {

// Real cryptographic fixture using the production handshake/state helpers.
// Exchanges are in-process adapters, not a real relay network or telescoping
// demonstration. Controller credential delivery remains cross-process.
[[nodiscard]] inline bool exercise(
    const control::NativeCredentialSet& credentials,
    std::span<const control::NativeRelayTrustContext> trusted,
    const control::NativeTerminalTrustContext& terminal_trust,
    const crypto::Ed25519PrivateKey& identity_ed,
    const crypto::MlDsa65PrivateKey& identity_pq,
    unsigned attack)
{
    using namespace control;
    using namespace ::aegis::protocol;

    struct RelayIdentity {
        crypto::Ed25519KeyPair ed{};
        crypto::MlDsa65KeyPair pq{};
    };

    const auto count = trusted.size();
    std::vector<std::unique_ptr<RelayIdentity>> identities{};
    std::vector<relay::CircuitState> states(count);
    for (std::size_t i = 0; i < count; ++i) {
        auto identity = std::make_unique<RelayIdentity>();
        if (!crypto::ed25519_generate_key_pair(identity->ed) ||
            !crypto::ml_dsa_65_generate_key_pair(identity->pq))
            return false;
        identities.push_back(std::move(identity));
    }

    struct CleanStates {
        std::vector<relay::CircuitState>& states;
        ~CleanStates() {
            for (auto& state : states) {
                state.hop_key.clear();
                state.pending_hybrid.reset();
                state.established = false;
            }
        }
    } cleanup{states};

    NativeClientEstablishedCircuit circuit{};
    std::set<std::uint64_t> consumed{};
    unsigned creates{};
    unsigned confirms{};

    auto current_trust =
        std::vector<NativeRelayTrustContext>(trusted.begin(), trusted.end());
    if (attack == 3)
        ++current_trust.front().inventory_generation;

    const bool established = establish_native_credential_flow(
        credentials, credentials.session_id, credentials.initiator_id,
        credentials.initiator_keys, credentials.direction,
        current_trust, terminal_trust, identity_ed, identity_pq, circuit,
        [&](auto plan, auto admissions, auto& owned) {
            return owned.establish(
                plan, [&](auto selected, std::vector<NativeDataHop>& keys) {
                    for (std::size_t i = 0; i < selected.size(); ++i) {
                        const auto& hop = selected[i];

                        const auto exchange =
                            [&](const Cell& request, Cell& response) {
                            response = Cell{};
                            response.header = request.header;

                            if (request.header.message_type ==
                                    MessageType::circuit_create) {
                                ++creates;
                                auto payload = request.payload;
                                if (attack == 4 && i == 0 &&
                                    payload.size() > 15)
                                    payload[14] ^= 1;

                                std::vector<std::uint8_t> inner{};
                                std::array<std::uint8_t, 32> reference{};
                                const auto now = native_credential_time();
                                if (!verify_native_session_admission(
                                        payload, trusted[i], hop.circuit_id,
                                        now, inner, reference))
                                    return false;

                                std::vector<std::uint8_t> handshake{};
                                if (i + 1 == selected.size()) {
                                    NativeTerminalAdmission admission{};
                                    if (!verify_native_terminal_admission(
                                            inner, terminal_trust,
                                            hop.circuit_id,
                                            credentials.direction,
                                            credentials.initiator_id,
                                            credentials.initiator_keys,
                                            now, admission))
                                        return false;
                                    handshake = admission.handshake.request;
                                } else {
                                    NativeAdmissionEnvelope admission{};
                                    NativeHandshakeEnvelope parsed{};
                                    if (!decode_native_admission(
                                            inner, admission) ||
                                        !verify_native_admission(
                                            admission, trusted[i],
                                            credentials.initiator_id,
                                            credentials.initiator_keys,
                                            hop.circuit_id, now) ||
                                        !decode_native_handshake(
                                            admission.handshake, parsed))
                                        return false;
                                    handshake = parsed.request;
                                }

                                CircuitCreateV2Payload create{};
                                CircuitCreatedV2Payload created{};
                                if (!deserialize_circuit_create_v2(
                                        handshake, create) ||
                                    !consumed.insert(hop.circuit_id).second ||
                                    !relay::prepare_hybrid_create_v2(
                                        create, hop.circuit_id,
                                        request.header.sequence_number,
                                        hop.relay_id,
                                        identities[i]->ed.private_key,
                                        identities[i]->pq.private_key,
                                        states[i], created))
                                    return false;

                                states[i].native_session_reference = reference;
                                if (attack == 1 && i == 0)
                                    created.ed25519_signature[0] ^= 1;
                                const auto wire =
                                    serialize_circuit_created_v2(created);
                                response.header.message_type =
                                    MessageType::circuit_created;
                                response.payload.assign(wire.begin(), wire.end());
                                return true;
                            }

                            if (request.header.message_type !=
                                    MessageType::circuit_confirm ||
                                !states[i].pending_hybrid ||
                                !states[i].pending_hybrid->matches(
                                    request.header.sequence_number,
                                    request.payload,
                                    relay::PendingHybridConfirmation::
                                        Clock::now()))
                                return false;

                            ++confirms;
                            const auto acknowledgment =
                                states[i].pending_hybrid->acknowledgment;
                            if (!states[i].transition_handshake(
                                    relay::HandshakeState::established))
                                return false;
                            states[i].pending_hybrid.reset();
                            states[i].established = true;
                            response.header.message_type =
                                MessageType::circuit_confirmed;
                            response.payload.assign(
                                acknowledgment.begin(), acknowledgment.end());
                            if (attack == 2 && i == 0)
                                response.payload[0] ^= 1;
                            return true;
                        };

                        const crypto::HybridPublicKeys relay_keys{
                            identities[i]->ed.public_key,
                            identities[i]->pq.public_key
                        };
                        NativeDataHop established_hop{};
                        established_hop.relay_id = hop.relay_id;
                        established_hop.circuit_id = hop.circuit_id;
                        if (!establish_hybrid_hop_with_trusted_keys(
                                hop.relay_id, hop.circuit_id, 1,
                                relay_keys, exchange, established_hop.key,
                                admissions[i]) ||
                            !states[i].established ||
                            CRYPTO_memcmp(
                                established_hop.key.data(),
                                states[i].hop_key.data(),
                                established_hop.key.size()) != 0)
                            return false;

                        keys.push_back(std::move(established_hop));
                    }
                    return true;
                });
        });

    if (attack != 0) {
        const bool no_application_keys = !established && !circuit.active();
        const bool no_connections_if_denied =
            attack != 3 || (creates == 0 && confirms == 0);
        std::cout << "HYBRID FLOW NEGATIVE mode=" << attack
                  << " creates=" << creates
                  << " confirms=" << confirms << '\n';
        return no_application_keys && no_connections_if_denied;
    }

    if (!established || creates != count || confirms != count ||
        circuit.data().hop_count() != count)
        return false;

    const std::vector<std::uint8_t> plaintext{
        'A','E','G','I','S','-','H','Y','B','R','I','D','-','F','L','O','W'
    };
    Cell data{};
    if (!circuit.data().build_data(plaintext, data))
        return false;

    auto nested = data.payload;
    for (std::size_t i = 0; i < count; ++i) {
        crypto::OnionLayer layer{};
        std::vector<std::uint8_t> opened{};
        const auto aad = crypto::make_cell_aad(
            hybrid_protocol_version, states[i].circuit_id,
            data.header.sequence_number, trusted[i].relay_id);
        if (!crypto::deserialize_onion_layer(nested, layer) ||
            !crypto::onion_layer_decrypt(
                states[i].hop_key, layer, aad, opened))
            return false;
        nested = std::move(opened);
    }
    if (nested != plaintext)
        return false;

    std::vector<std::uint8_t> retirement{};
    common::SequenceNumber retirement_sequence{};
    if (!circuit.data().prepare_encrypted_retirement(
            retirement, retirement_sequence) ||
        circuit.active() || circuit.data().hop_count() != 0 ||
        retirement_sequence <= data.header.sequence_number)
        return false;

    for (std::size_t i = 0; i < count; ++i) {
        Cell retire{};
        retire.header.protocol_version = hybrid_protocol_version;
        retire.header.message_type = MessageType::circuit_retire;
        retire.header.circuit_id = states[i].circuit_id;
        retire.header.sequence_number = retirement_sequence;
        retire.payload = std::move(retirement);
        RecursiveRetirementEnvelope decoded{};
        if (!open_encrypted_retirement(
                retire, trusted[i].relay_id, states[i].hop_key, decoded) ||
            decoded.local.header.circuit_id != states[i].circuit_id)
            return false;
        retirement = std::move(decoded.downstream);
    }
    if (!retirement.empty())
        return false;

    std::cout << "REAL HYBRID FLOW FIXTURE PASS hops=" << count
              << " create=" << creates
              << " confirm=" << confirms
              << " encrypted-data=verified"
              << " encrypted-retirement=verified"
              << " client-keys=cleared\n";
    return true;
}

} // namespace aegis::client::hybrid_flow_fixture
