#pragma once

#include <aegis/control/native_allocation_registry.hpp>
#include <aegis/control/native_peer_proof.hpp>
#include <aegis/control/native_handshake_wire.hpp>
#include <aegis/control/native_initiator_binding.hpp>
#include <aegis/control/native_initiator_wire.hpp>
#include <aegis/control/native_admission_envelope.hpp>
#include <aegis/control/native_terminal_replay.hpp>
#include <aegis/persistence/native_allocation_storage.hpp>

#include <cstdint>
#include <optional>
#include <span>
#include <cstdlib>
#include <filesystem>
#include <memory>
#include <string_view>

namespace aegis::relay {

class NativeRuntime final {
public:
    NativeRuntime() = default;

    NativeRuntime(const NativeRuntime&) = delete;
    NativeRuntime& operator=(const NativeRuntime&) = delete;

    [[nodiscard]] bool initialize(
        bool fixed_route_configured,
        bool laboratory_fixture_configured)
    {
        const char* mode =
            std::getenv("AEGIS_NATIVE_ROUTING");

        const char* database =
            std::getenv("AEGIS_NATIVE_REPLAY_DATABASE");

        const char* policy =
            std::getenv("AEGIS_NATIVE_STORAGE_POLICY");

        if (mode == nullptr ||
            std::string_view(mode) == "0") {
            return database == nullptr &&
                   policy == nullptr;
        }

        if (std::string_view(mode) != "1")
            return false;

        if (fixed_route_configured ||
            laboratory_fixture_configured ||
            database == nullptr ||
            policy == nullptr ||
            registry_ != nullptr) {
            return false;
        }

        if (!std::filesystem::path(database).is_absolute() ||
            !std::filesystem::path(policy).is_absolute()) {
            return false;
        }

        const auto result = storage_.initialize(
            database,
            std::filesystem::path(policy));

        if (result != persistence::
                SqliteInitializationResult::success) {
            return false;
        }

        auto* store = storage_.get();

        if (store == nullptr)
            return false;

        registry_ =
            std::make_unique<
                control::NativeAllocationRegistry>(*store);

        return true;
    }

    [[nodiscard]] bool enabled() const noexcept
    {
        return registry_ != nullptr;
    }

    [[nodiscard]] control::NativeAllocationRegistry*
    registry() noexcept
    {
        if (storage_.get() == nullptr)
            return nullptr;

        return registry_.get();
    }


    [[nodiscard]] control::NativeAllocationAcceptance
    accept_allocation(
        std::span<const std::uint8_t> wire,
        const control::NativeRelayTrustContext& trusted,
        std::uint64_t now)
    {
        auto* active = registry();

        if (active == nullptr) {
            return control::NativeAllocationAcceptance::
                storage_error;
        }

        (void)active->prune_expired(now);

        return active->accept(wire, trusted, now);
    }


    // Peer keys must be independently resolved through
    // authenticated Trust state, never from the request.
private:
    [[nodiscard]] std::optional<control::ExtensionGrantV1>
    claim_authenticated_handshake(
        std::uint64_t circuit_id,
        const control::NativeRelayTrustContext& trusted,
        const crypto::HybridPublicKeys& trusted_peer_keys,
        std::span<const std::uint8_t> handshake_request,
        const crypto::HybridSignature& peer_signature,
        std::uint64_t now)
    {
        auto* active = registry();

        if (active == nullptr ||
            active->handshake_claimed(circuit_id)) {
            return std::nullopt;
        }

        const auto expected =
            active->admission_binding(
                circuit_id, trusted, now);

        if (!expected) {
            return std::nullopt;
        }

        if (!control::verify_native_peer_proof(
                *expected,
                handshake_request,
                trusted_peer_keys,
                peer_signature,
                now)) {
            return std::nullopt;
        }

        return active->claim_handshake(
            circuit_id, trusted, now);
    }


    [[nodiscard]] std::optional<control::ExtensionGrantV1>
    admit_native_handshake(
        std::uint64_t circuit_id,
        const control::NativeRelayTrustContext& trusted,
        const crypto::HybridPublicKeys& trusted_peer_keys,
        std::span<const std::uint8_t> wire,
        std::uint64_t now,
        std::vector<std::uint8_t>& request)
    {
        control::NativeHandshakeEnvelope envelope{};

        if (!control::decode_native_handshake(
                wire, envelope)) {
            return std::nullopt;
        }

        auto admitted = claim_authenticated_handshake(
            circuit_id,
            trusted,
            trusted_peer_keys,
            envelope.request,
            envelope.signature,
            now);

        if (!admitted) {
            return std::nullopt;
        }

        request = std::move(envelope.request);
        return admitted;
    }


public:
private:
    [[nodiscard]] std::optional<control::ExtensionGrantV1>
    admit_bound_native_handshake(
        std::uint64_t circuit_id,
        const control::NativeRelayTrustContext& trusted,
        const control::NativeInitiatorBinding& initiator,
        std::string_view trusted_initiator_id,
        const crypto::HybridPublicKeys& trusted_initiator_keys,
        std::span<const std::uint8_t> wire,
        std::uint64_t now,
        std::vector<std::uint8_t>& request)
    {
        auto* active = registry();

        if (active == nullptr ||
            active->handshake_claimed(circuit_id)) {
            return std::nullopt;
        }

        auto expected = active->admission_binding(
            circuit_id, trusted, now);

        if (!expected ||
            !control::verify_native_initiator_binding(
                initiator,
                *expected,
                trusted,
                trusted_initiator_id,
                trusted_initiator_keys,
                now)) {
            return std::nullopt;
        }

        return admit_native_handshake(
            circuit_id,
            trusted,
            trusted_initiator_keys,
            wire,
            now,
            request);
    }


    [[nodiscard]] std::optional<control::ExtensionGrantV1>
    admit_native_wire(
        std::uint64_t circuit_id,
        const control::NativeRelayTrustContext& trusted,
        std::string_view trusted_initiator_id,
        const crypto::HybridPublicKeys& trusted_initiator_keys,
        std::span<const std::uint8_t> authorization_wire,
        std::span<const std::uint8_t> handshake_wire,
        std::uint64_t now,
        std::vector<std::uint8_t>& request)
    {
        control::NativeInitiatorBinding initiator{};

        if (!control::decode_native_initiator_wire(
                authorization_wire, initiator)) {
            return std::nullopt;
        }

        return admit_bound_native_handshake(
            circuit_id,
            trusted,
            initiator,
            trusted_initiator_id,
            trusted_initiator_keys,
            handshake_wire,
            now,
            request);
    }


public:
    [[nodiscard]] std::optional<control::ExtensionGrantV1>
    admit_native_envelope(
        std::uint64_t circuit_id,
        const control::NativeRelayTrustContext& trusted,
        std::string_view trusted_initiator_id,
        const crypto::HybridPublicKeys& trusted_initiator_keys,
        std::span<const std::uint8_t> wire,
        std::uint64_t now,
        std::vector<std::uint8_t>& request)
    {
        control::NativeAdmissionEnvelope envelope{};

        if (!control::decode_native_admission(
                wire, envelope) ||
            !control::verify_native_admission(
                envelope,
                trusted,
                trusted_initiator_id,
                trusted_initiator_keys,
                circuit_id,
                now)) {
            return std::nullopt;
        }


        // All envelope credentials have been verified.
        // Persist replay protection before claiming admission.
        auto* active = registry();

        if (active == nullptr ||
            active->handshake_claimed(circuit_id)) {
            return std::nullopt;
        }

        auto retained = active->admission_binding(
            circuit_id, trusted, now);

        control::SignedNativeAllocationContext received{};

        if (!control::decode_signed_native_allocation(
                envelope.allocation, received)) {
            return std::nullopt;
        }

        if (retained) {
            std::vector<std::uint8_t> retained_bytes{};
            std::vector<std::uint8_t> received_bytes{};

            if (!control::encode_native_allocation_context(
                    *retained, retained_bytes) ||
                !control::encode_native_allocation_context(
                    received.expected_binding, received_bytes) ||
                retained_bytes != received_bytes) {
                return std::nullopt;
            }
        }

        if (!retained) {
            if (accept_allocation(
                    envelope.allocation,
                    trusted,
                    now) !=
                control::NativeAllocationAcceptance::accepted) {
                return std::nullopt;
            }
        }

        return admit_native_wire(
            circuit_id,
            trusted,
            trusted_initiator_id,
            trusted_initiator_keys,
            envelope.initiator,
            envelope.handshake,
            now,
            request);
    }



    // Terminal and intermediate admissions share the
    // same managed durable replay store.
    //
    // Boundary identity and initiator credentials must
    // originate from independently authenticated Trust
    // state, never from the incoming admission message.
    //
    // This method authenticates and consumes admission.
    // It does not activate a circuit or authorize data
    // forwarding by itself.

    [[nodiscard]] bool admit_terminal_envelope(
        std::uint64_t circuit_id,
        control::ExtensionGrantDirection direction,
        const control::NativeTerminalTrustContext& trusted,
        std::string_view trusted_initiator_id,
        const crypto::HybridPublicKeys& trusted_initiator_keys,
        std::span<const std::uint8_t> wire,
        std::uint64_t now,
        control::NativeTerminalAdmission& output)
    {
        if (!enabled() || circuit_id == 0) {
            return false;
        }

        auto* replay = storage_.get();

        if (replay == nullptr) {
            return false;
        }

        return control::admit_durable_native_terminal(
            *replay,
            wire,
            trusted,
            circuit_id,
            direction,
            trusted_initiator_id,
            trusted_initiator_keys,
            now,
            output);
    }


    [[nodiscard]] bool has_authenticated_admission(
        std::uint64_t circuit_id)
    {
        auto* active = registry();

        return circuit_id != 0 &&
               active != nullptr &&
               active->handshake_claimed(circuit_id);
    }

    [[nodiscard]] bool authorize_extension(
        const control::SignedExtensionGrantV1& grant,
        std::uint64_t circuit_id,
        const control::NativeRelayTrustContext& trusted,
        std::uint64_t now)
    {
        auto* active = registry();

        return active != nullptr &&
               active->handshake_claimed(circuit_id) &&
               active->authorize_extension(
                   grant, circuit_id, trusted, now);
    }

    [[nodiscard]] bool retire_allocation(
        std::uint64_t circuit_id)
    {
        auto* active = registry();

        return active != nullptr &&
               active->retire(circuit_id);
    }

private:
    persistence::NativeAllocationStorage storage_;
    std::unique_ptr<
        control::NativeAllocationRegistry> registry_;
};

} // namespace aegis::relay
