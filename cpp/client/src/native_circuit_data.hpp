#pragma once

#include <aegis/crypto/cell_crypto_context.hpp>
#include <aegis/crypto/hop_key.hpp>
#include <aegis/crypto/onion_layer.hpp>
#include <aegis/protocol/authenticated_retirement.hpp>
#include <aegis/protocol/recursive_retirement.hpp>
#include <aegis/protocol/cell_serialization.hpp>
#include <aegis/protocol/constants.hpp>

#include <algorithm>
#include <limits>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace aegis::client {

struct NativeDataHop {
    std::string relay_id;
    common::CircuitId circuit_id{};
    crypto::HopKey key{};
};

class NativeCircuitData final {
public:
    NativeCircuitData() = default;

    NativeCircuitData(const NativeCircuitData&) = delete;
    NativeCircuitData& operator=(const NativeCircuitData&) = delete;
    NativeCircuitData(NativeCircuitData&&) = delete;
    NativeCircuitData& operator=(NativeCircuitData&&) = delete;

    ~NativeCircuitData()
    {
        close();
    }

    [[nodiscard]] bool initialize(
        std::vector<NativeDataHop> hops)
    {
        if (initialized_ ||
            hops.size() < 3 ||
            hops.size() > 4) {
            return false;
        }

        for (std::size_t i = 0; i < hops.size(); ++i) {
            const auto& hop = hops[i];

            if (hop.relay_id.empty() ||
                hop.circuit_id == 0) {
                return false;
            }

            if (std::all_of(
                    hop.key.data(),
                    hop.key.data() + hop.key.size(),
                    [](auto byte) { return byte == 0; })) {
                return false;
            }

            for (std::size_t j = 0; j < i; ++j) {
                if (hop.relay_id == hops[j].relay_id ||
                    hop.circuit_id == hops[j].circuit_id ||
                    CRYPTO_memcmp(
                        hop.key.data(),
                        hops[j].key.data(),
                        hop.key.size()) == 0) {
                    return false;
                }
            }
        }

        hops_ = std::move(hops);
        initialized_ = true;
        active_ = true;

        return true;
    }

    [[nodiscard]] bool active() const noexcept
    {
        return active_;
    }

    [[nodiscard]] std::size_t hop_count() const noexcept
    {
        return hops_.size();
    }

    [[nodiscard]] common::SequenceNumber
    last_sequence() const noexcept
    {
        return sequence_;
    }

    [[nodiscard]] std::size_t maximum_plaintext() const noexcept
    {
        if (!active_)
            return 0;

        return protocol::max_payload_size -
            hops_.size() * crypto::onion_layer_header_size;
    }

    [[nodiscard]] bool build_data(
        std::span<const std::uint8_t> plaintext,
        protocol::Cell& output)
    {
        output = protocol::Cell{};

        if (!active_ ||
            plaintext.empty() ||
            plaintext.size() > maximum_plaintext()) {
            return false;
        }

        if (sequence_ ==
            std::numeric_limits<common::SequenceNumber>::max()) {
            close();
            return false;
        }

        // Reserve before encryption. Never roll back.
        ++sequence_;

        std::vector<std::uint8_t> nested(
            plaintext.begin(), plaintext.end());

        for (std::size_t i = hops_.size(); i > 0; --i) {
            const auto& hop = hops_[i - 1];

            const auto nonce =
                crypto::make_cell_nonce(sequence_);

            const auto aad =
                crypto::make_cell_aad(
                    protocol::hybrid_protocol_version,
                    hop.circuit_id,
                    sequence_,
                    hop.relay_id);

            crypto::OnionLayer layer{};
            crypto::SerializedOnionLayer wire{};

            const bool encrypted =
                crypto::onion_layer_encrypt(
                    hop.key,
                    nonce,
                    nested,
                    aad,
                    layer) &&
                crypto::serialize_onion_layer(
                    layer, wire);

            if (!nested.empty())
                OPENSSL_cleanse(
                    nested.data(), nested.size());

            if (!encrypted) {
                close();
                return false;
            }

            nested = std::move(wire);
        }

        protocol::Cell candidate{};

        candidate.header.protocol_version =
            protocol::hybrid_protocol_version;

        candidate.header.message_type =
            protocol::MessageType::relay_data;

        candidate.header.circuit_id =
            hops_.front().circuit_id;

        candidate.header.sequence_number =
            sequence_;

        candidate.payload = std::move(nested);

        if (!protocol::serialize_cell(candidate).success()) {
            close();
            return false;
        }

        output = std::move(candidate);

        return true;
    }

    // Produces one authenticated retirement control per hop.
    // Transport and downstream propagation are separate.
    [[nodiscard]] bool prepare_retirement(
        std::vector<protocol::Cell>& output)
    {
        output.clear();

        if (!active_)
            return false;

        if (sequence_ ==
            std::numeric_limits<common::SequenceNumber>::max()) {
            close();
            return false;
        }

        ++sequence_;

        std::vector<protocol::Cell> candidate{};

        for (const auto& hop : hops_) {
            protocol::Cell cell{};

            if (!protocol::build_authenticated_retirement(
                    hop.circuit_id,
                    sequence_,
                    hop.relay_id,
                    hop.key,
                    cell)) {
                close();
                return false;
            }

            candidate.push_back(std::move(cell));
        }

        output = std::move(candidate);

        close();

        return true;
    }


    // Construct an authenticated, encrypted retirement chain.
    // The returned bytes are not application relay_data.
    // A dedicated runtime dispatch must transport them.
    [[nodiscard]] bool prepare_encrypted_retirement(
        std::vector<std::uint8_t>& output,
        common::SequenceNumber& retirement_sequence)
    {
        output.clear();
        retirement_sequence = 0;

        if (!active_)
            return false;

        if (sequence_ ==
            std::numeric_limits<
                common::SequenceNumber>::max()) {
            close();
            return false;
        }

        // Share the data sequence space to prevent nonce reuse.
        ++sequence_;

        std::vector<std::uint8_t> nested{};

        for (std::size_t i = hops_.size(); i > 0; --i) {
            const auto& hop = hops_[i - 1];

            protocol::RecursiveRetirementEnvelope envelope{};

            if (!protocol::build_authenticated_retirement(
                    hop.circuit_id,
                    sequence_,
                    hop.relay_id,
                    hop.key,
                    envelope.local)) {
                close();
                return false;
            }

            envelope.downstream = std::move(nested);

            std::vector<std::uint8_t> plaintext{};

            if (!protocol::serialize_recursive_retirement(
                    envelope, plaintext)) {
                close();
                return false;
            }

            const auto nonce =
                crypto::make_cell_nonce(sequence_);

            auto aad = crypto::make_cell_aad(
                protocol::hybrid_protocol_version,
                hop.circuit_id,
                sequence_,
                hop.relay_id);

            constexpr std::string_view domain{
                "AegisRoute/v1/recursive-retirement"
            };

            aad.insert(
                aad.begin(),
                domain.begin(),
                domain.end());

            crypto::OnionLayer layer{};
            crypto::SerializedOnionLayer wire{};

            const bool encrypted =
                crypto::onion_layer_encrypt(
                    hop.key,
                    nonce,
                    plaintext,
                    aad,
                    layer) &&
                crypto::serialize_onion_layer(
                    layer, wire);

            if (!plaintext.empty())
                OPENSSL_cleanse(
                    plaintext.data(), plaintext.size());

            if (!encrypted ||
                wire.size() > protocol::max_payload_size) {
                close();
                return false;
            }

            nested = std::move(wire);
        }

        retirement_sequence = sequence_;
        output = std::move(nested);

        close();

        return true;
    }

    void close() noexcept
    {
        active_ = false;

        for (auto& hop : hops_)
            hop.key.clear();

        hops_.clear();
    }

private:
    bool initialized_{false};
    bool active_{false};

    common::SequenceNumber sequence_{0};

    std::vector<NativeDataHop> hops_{};
};

} // namespace aegis::client
