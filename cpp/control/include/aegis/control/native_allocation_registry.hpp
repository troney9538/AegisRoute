#pragma once

#include <aegis/control/native_allocation_wire.hpp>
#include <aegis/persistence/sqlite_allocation_replay_store.hpp>

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <utility>

namespace aegis::control {

enum class NativeAllocationAcceptance {
    accepted,
    invalid_authorization,
    duplicate_circuit,
    capacity_exhausted,
    storage_error
};

// The process-local constructor is for isolated tests.
// Native runtime must supply a durable replay store.
//
// Trust context must originate independently from
// authenticated runtime configuration and inventory.
//
// Intended for serialized access by the relay event loop.
class NativeAllocationRegistry {
public:
    explicit NativeAllocationRegistry(
        std::size_t maximum_entries = 4096)
        : maximum_entries_{maximum_entries}
    {}

    explicit NativeAllocationRegistry(
        persistence::SqliteAllocationReplayStore& store,
        std::size_t maximum_entries = 4096)
        : maximum_entries_{maximum_entries},
          replay_store_{&store}
    {}

    [[nodiscard]] NativeAllocationAcceptance accept(
        std::span<const std::uint8_t> wire,
        const NativeRelayTrustContext& trusted,
        std::uint64_t now)
    {
        auto verified =
            verify_native_allocation_wire(
                wire, trusted, now);

        if (!verified) {
            return NativeAllocationAcceptance::
                invalid_authorization;
        }

        const auto circuit_id =
            verified->binding().circuit_id;

        if (entries_.contains(circuit_id)) {
            return NativeAllocationAcceptance::
                duplicate_circuit;
        }

        if (entries_.size() >= maximum_entries_) {
            return NativeAllocationAcceptance::
                capacity_exhausted;
        }

        if (replay_store_ != nullptr) {
            using Result =
                persistence::ReplayAcceptanceResult;

            const auto result =
                replay_store_->consume(circuit_id);

            if (result == Result::storage_error) {
                return NativeAllocationAcceptance::
                    storage_error;
            }

            if (result != Result::accepted) {
                return NativeAllocationAcceptance::
                    duplicate_circuit;
            }
        }

        entries_.emplace(
            circuit_id,
            Entry{std::move(*verified), false});

        return NativeAllocationAcceptance::accepted;
    }


    // Retrieve only independently verified, retained allocation
    // context. No incoming grant supplies the expected binding.
    [[nodiscard]] std::optional<ExtensionGrantV1>
    admission_binding(
        std::uint64_t circuit_id,
        const NativeRelayTrustContext& trusted,
        std::uint64_t now) const
    {
        if (circuit_id == 0 || now == 0 ||
            trusted.inventory_generation == 0 ||
            (replay_store_ != nullptr &&
             replay_store_->quarantined())) {
            return std::nullopt;
        }

        const auto it = entries_.find(circuit_id);

        if (it == entries_.end() ||
            it->second.retired) {
            return std::nullopt;
        }

        const auto& binding =
            it->second.context.binding();

        if (binding.circuit_id != circuit_id ||
            binding.issuer_key_id !=
                trusted.issuer_key_id ||
            binding.relay_id != trusted.relay_id ||
            binding.relay_instance_id !=
                trusted.relay_instance_id ||
            binding.inventory_generation !=
                trusted.inventory_generation ||
            binding.expires_at_unix_seconds <= now) {
            return std::nullopt;
        }

        if (!it->second.context.revalidate(
                trusted, now)) {
            return std::nullopt;
        }

        return binding;
    }


    // Call only after authenticating the initiating peer
    // and validating its handshake request.
    //
    // A successful claim is single-use. Failed handshakes
    // require retirement and a fresh Controller allocation.
    [[nodiscard]] std::optional<ExtensionGrantV1>
    claim_handshake(
        std::uint64_t circuit_id,
        const NativeRelayTrustContext& trusted,
        std::uint64_t now)
    {
        const auto binding =
            admission_binding(circuit_id, trusted, now);

        if (!binding) {
            return std::nullopt;
        }

        auto& entry = entries_.at(circuit_id);

        if (entry.handshake_claimed) {
            return std::nullopt;
        }

        entry.handshake_claimed = true;

        return binding;
    }

    [[nodiscard]] bool handshake_claimed(
        std::uint64_t circuit_id) const noexcept
    {
        const auto it = entries_.find(circuit_id);

        return it != entries_.end() &&
               !it->second.retired &&
               it->second.handshake_claimed;
    }

    [[nodiscard]] bool authorize_extension(
        const SignedExtensionGrantV1& grant,
        std::uint64_t circuit_id,
        const NativeRelayTrustContext& trusted,
        std::uint64_t now) const
    {
        const auto admitted =
            admission_binding(circuit_id, trusted, now);

        if (!admitted) {
            return false;
        }

        const auto& context =
            entries_.at(circuit_id).context;

        const auto& binding = *admitted;

        // Verify against current pinned grant keys as
        // well as the keys retained at acceptance.
        NativeGrantAuthorizationContext current{};

        current.expected_binding = binding;
        current.pinned_issuer_keys =
            trusted.grant_issuer_keys;
        current.authenticated_allocation = true;

        return context.authorize(
                   grant, circuit_id, now) &&
               authorize_native_extension(
                   grant, current, now);
    }

    // Retain the circuit ID as a tombstone.
    // Retirement must not permit replay or reuse.
    [[nodiscard]] bool retire(
        std::uint64_t circuit_id)
    {
        const auto it = entries_.find(circuit_id);

        if (it == entries_.end() ||
            it->second.retired) {
            return false;
        }

        if (replay_store_ != nullptr) {
            entries_.erase(it);
        } else {
            it->second.retired = true;
        }

        return true;
    }

    // Removes expired setup authorization only.
    // Established circuit state is maintained separately.
    [[nodiscard]] std::size_t prune_expired(
        std::uint64_t now)
    {
        if (replay_store_ == nullptr || now == 0) {
            return 0;
        }

        std::size_t removed = 0;

        for (auto it = entries_.begin();
             it != entries_.end();) {
            if (it->second.context.binding().
                    expires_at_unix_seconds <= now) {
                it = entries_.erase(it);
                ++removed;
            } else {
                ++it;
            }
        }

        return removed;
    }

    [[nodiscard]] std::size_t size() const noexcept
    {
        return entries_.size();
    }

private:
    struct Entry {
        VerifiedNativeAllocationContext context;
        bool retired;
        bool handshake_claimed{false};
    };

    std::size_t maximum_entries_;
    persistence::SqliteAllocationReplayStore*
        replay_store_{nullptr};
    std::map<std::uint64_t, Entry> entries_{};
};

} // namespace aegis::control
