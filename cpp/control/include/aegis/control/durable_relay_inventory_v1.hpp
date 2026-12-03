#pragma once

#include <aegis/control/relay_inventory_receive_v1.hpp>
#include <aegis/persistence/sqlite_relay_inventory_store.hpp>

#include <algorithm>
#include <type_traits>

namespace aegis::control {

enum class DurableInventoryResult {
    applied,
    empty,
    rejected,
    stale_generation,
    storage_error
};

namespace detail {

inline constexpr std::size_t inventory_frame_overhead_v1 =
    RelayInventoryLengthV1{}.size() +
    crypto::ed25519_signature_size + crypto::ml_dsa_65_signature_size;

[[nodiscard]] inline InventoryApplyResult verify_inventory_frame_v1(
    RouteEvaluationService& candidate,
    std::span<const std::uint8_t> frame,
    const crypto::HybridPublicKeys& pinned_keys)
{
    if (frame.size() < inventory_frame_overhead_v1)
        return InventoryApplyResult::invalid_snapshot;

    std::uint32_t length{};
    if (!decode_relay_inventory_length_v1(frame.first<4>(), length) ||
        frame.size() - inventory_frame_overhead_v1 != length)
        return InventoryApplyResult::invalid_snapshot;

    crypto::HybridSignature signature{};
    auto signature_bytes = frame.subspan(4);
    std::copy_n(signature_bytes.begin(), signature.ed25519.size(),
                signature.ed25519.begin());
    signature_bytes = signature_bytes.subspan(signature.ed25519.size());
    std::copy_n(signature_bytes.begin(), signature.ml_dsa_65.size(),
                signature.ml_dsa_65.begin());

    return receive_signed_relay_inventory_v1(
        candidate, frame.subspan(inventory_frame_overhead_v1),
        signature, pinned_keys);
}

} // namespace detail

// Serialize these operations with route evaluation and health updates.
[[nodiscard]] inline DurableInventoryResult apply_durable_relay_inventory_v1(
    sqlite3* db, RouteEvaluationService& policy,
    std::span<const std::uint8_t> frame,
    const crypto::HybridPublicKeys& pinned_keys)
{
    using Result = DurableInventoryResult;
    using Write = persistence::RelayInventoryWriteResult;
    static_assert(std::is_nothrow_move_assignable_v<RouteEvaluationService>);

    auto candidate = policy;
    const auto verification = detail::verify_inventory_frame_v1(
        candidate, frame, pinned_keys);
    if (verification == InventoryApplyResult::stale_generation)
        return Result::stale_generation;
    if (verification != InventoryApplyResult::applied)
        return Result::rejected;

    const auto stored = persistence::store_relay_inventory(
        db, candidate.inventory_generation(), frame);
    if (stored == Write::stale_generation)
        return Result::stale_generation;
    if (stored != Write::stored)
        return Result::storage_error;

    policy = std::move(candidate);
    return Result::applied;
}

[[nodiscard]] inline DurableInventoryResult restore_durable_relay_inventory_v1(
    sqlite3* db, RouteEvaluationService& policy,
    const crypto::HybridPublicKeys& pinned_keys)
{
    using Result = DurableInventoryResult;
    using Read = persistence::RelayInventoryReadResult;
    if (policy.inventory_generation() != 0)
        return Result::rejected;

    persistence::StoredRelayInventory saved{};
    const auto read = persistence::load_relay_inventory(
        db, max_relay_inventory_bytes_v1 + detail::inventory_frame_overhead_v1,
        saved);
    if (read == Read::empty)
        return Result::empty;
    if (read != Read::loaded)
        return Result::storage_error;

    RouteEvaluationService candidate{};
    if (detail::verify_inventory_frame_v1(candidate, saved.frame, pinned_keys) !=
            InventoryApplyResult::applied ||
        candidate.inventory_generation() != saved.generation)
        return Result::rejected;

    policy = std::move(candidate);
    return Result::applied;
}

} // namespace aegis::control
