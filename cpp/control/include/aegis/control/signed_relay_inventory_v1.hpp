#pragma once

#include <aegis/control/health_report_message.hpp>
#include <aegis/control/route_evaluation_service.hpp>
#include <aegis/crypto/hybrid_signature.hpp>

#include <utility>

namespace aegis::control {

[[nodiscard]] inline bool encode_relay_inventory_v1(
    const RelayInventorySnapshot& snapshot,
    std::vector<std::uint8_t>& output)
{
    constexpr std::size_t max_relays = 1024;
    constexpr std::size_t max_field_bytes = 128;
    if (snapshot.generation == 0 || snapshot.relays.size() > max_relays)
        return false;

    std::vector<std::uint8_t> bytes{};
    if (!detail::append_string(bytes, "AegisRoute/DirectoryInventory/v1"))
        return false;
    detail::append_u64(bytes, snapshot.generation);
    detail::append_u32(bytes, static_cast<std::uint32_t>(snapshot.relays.size()));

    const auto append_field = [&](std::string_view field) {
        return field.size() <= max_field_bytes &&
            detail::append_string(bytes, field);
    };

    const auto append_address = [&](std::string_view address) {
        if (!address.empty())
            return append_field(address);
        detail::append_u32(bytes, 0);
        return true;
    };

    for (const auto& relay : snapshot.relays) {
        if (relay.relay_id.empty() || relay.instance_id.empty() ||
            !append_field(relay.relay_id) || !append_field(relay.instance_id) ||
            (relay.ipv4_address.empty() && relay.ipv6_address.empty()) ||
            !append_address(relay.ipv4_address) || !append_address(relay.ipv6_address))
            return false;

        bytes.push_back(static_cast<std::uint8_t>(relay.domain));
        bytes.push_back(static_cast<std::uint8_t>(relay.state));
    }

    output = std::move(bytes);
    return true;
}

[[nodiscard]] inline InventoryApplyResult apply_signed_relay_inventory_v1(
    RouteEvaluationService& policy,
    const RelayInventorySnapshot& snapshot,
    const crypto::HybridSignature& signature,
    const crypto::HybridPublicKeys& pinned_directory_keys)
{
    std::vector<std::uint8_t> bytes{};
    if (!encode_relay_inventory_v1(snapshot, bytes))
        return InventoryApplyResult::invalid_snapshot;
    if (!crypto::hybrid_verify(pinned_directory_keys, bytes, signature))
        return InventoryApplyResult::unauthorized_source;

    return policy.apply_inventory(snapshot, true);
}

} // namespace aegis::control
