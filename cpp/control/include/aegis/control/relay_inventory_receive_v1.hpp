#pragma once

#include <aegis/control/relay_inventory_decode_v1.hpp>
#include <aegis/control/relay_inventory_frame_v1.hpp>

namespace aegis::control {

[[nodiscard]] inline InventoryApplyResult receive_signed_relay_inventory_v1(
    RouteEvaluationService& policy,
    std::span<const std::uint8_t> bytes,
    const crypto::HybridSignature& signature,
    const crypto::HybridPublicKeys& pinned_directory_keys)
{
    if (bytes.empty() || bytes.size() > max_relay_inventory_bytes_v1)
        return InventoryApplyResult::invalid_snapshot;

    if (!crypto::hybrid_verify(pinned_directory_keys, bytes, signature))
        return InventoryApplyResult::unauthorized_source;

    RelayInventorySnapshot snapshot{};
    if (!decode_relay_inventory_v1(bytes, snapshot))
        return InventoryApplyResult::invalid_snapshot;

    return policy.apply_inventory(snapshot, true);
}

} // namespace aegis::control
