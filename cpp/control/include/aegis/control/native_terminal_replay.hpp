#pragma once

#include <aegis/control/native_terminal_admission.hpp>
#include <aegis/persistence/sqlite_allocation_replay_store.hpp>

namespace aegis::control {

// Use the same durable circuit identifier namespace as
// intermediate allocation admission.
//
// All authentication must succeed before consuming an ID.
// Successful consumption must never be undone by retirement.

[[nodiscard]] inline bool admit_durable_native_terminal(
    persistence::SqliteAllocationReplayStore& replay,
    std::span<const std::uint8_t> wire,
    const NativeTerminalTrustContext& trusted,
    std::uint64_t circuit_id,
    ExtensionGrantDirection direction,
    std::string_view trusted_initiator_id,
    const crypto::HybridPublicKeys& trusted_initiator_keys,
    std::uint64_t now,
    NativeTerminalAdmission& output)
{
    if (replay.quarantined() || circuit_id == 0) {
        return false;
    }

    NativeTerminalAdmission candidate{};

    if (!verify_native_terminal_admission(
            wire,
            trusted,
            circuit_id,
            direction,
            trusted_initiator_id,
            trusted_initiator_keys,
            now,
            candidate)) {
        return false;
    }

    if (replay.consume(circuit_id) !=
            persistence::ReplayAcceptanceResult::accepted) {
        return false;
    }

    output = std::move(candidate);
    return true;
}

} // namespace aegis::control
