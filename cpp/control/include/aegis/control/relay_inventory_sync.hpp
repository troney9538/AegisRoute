#pragma once

#include <aegis/control/relay_directory.hpp>

#include <cstdint>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace aegis::control {

struct RelayInventorySnapshot {
    std::uint64_t generation{0};
    std::vector<RelayRecord> relays{};
};

enum class InventoryApplyResult {
    applied,
    stale_generation,
    invalid_snapshot,
    unauthorized_source
};

class RelayInventorySync {
public:
    [[nodiscard]] InventoryApplyResult apply(
        const RelayInventorySnapshot& snapshot,
        bool authenticated_directory_source)
    {
        if (!authenticated_directory_source) {
            return InventoryApplyResult::unauthorized_source;
        }

        if (snapshot.generation == 0 ||
            snapshot.generation <= generation_) {
            return InventoryApplyResult::stale_generation;
        }

        RelayDirectory replacement{};
        std::set<std::string> identities{};

        for (const auto& relay : snapshot.relays) {
            if (relay.relay_id.empty() ||
                !identities.insert(relay.relay_id).second) {
                return InventoryApplyResult::invalid_snapshot;
            }

            if (!replacement.register_relay(relay)) {
                return InventoryApplyResult::invalid_snapshot;
            }
        }

        directory_ = std::move(replacement);
        generation_ = snapshot.generation;

        return InventoryApplyResult::applied;
    }

    [[nodiscard]] const RelayDirectory& directory() const noexcept
    {
        return directory_;
    }

    [[nodiscard]] std::uint64_t generation() const noexcept
    {
        return generation_;
    }

private:
    RelayDirectory directory_{};
    std::uint64_t generation_{0};
};

} // namespace aegis::control
