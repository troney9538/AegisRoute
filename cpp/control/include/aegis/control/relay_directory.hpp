#pragma once

#include <aegis/control/relay_health_registry.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace aegis::control {

enum class RelayDomain : char {
    A = 'A', B = 'B', C = 'C',
    D = 'D', E = 'E', F = 'F'
};

enum class RelayAdministrativeState {
    pending,
    enabled,
    quarantined,
    disabled
};

struct RelayRecord {
    std::string relay_id;
    RelayDomain domain{RelayDomain::A};
    std::string ipv4_address;
    std::string ipv6_address;
    RelayAdministrativeState state{
        RelayAdministrativeState::pending
    };
    std::string instance_id{};
};

class RelayDirectory {
public:
    [[nodiscard]]
    bool register_relay(RelayRecord record)
    {
        if (record.relay_id.empty() ||
            (record.ipv4_address.empty() &&
             record.ipv6_address.empty())) {
            return false;
        }

        if (records_.contains(record.relay_id))
            return false;

        const auto id = record.relay_id;
        records_.emplace(id, std::move(record));
        return true;
    }

    [[nodiscard]]
    const RelayRecord* find(
        std::string_view relay_id) const
    {
        const auto it = records_.find(
            std::string(relay_id));

        return it == records_.end()
            ? nullptr : &it->second;
    }

    [[nodiscard]]
    bool set_state(
        std::string_view relay_id,
        RelayAdministrativeState state)
    {
        const auto it = records_.find(
            std::string(relay_id));

        if (it == records_.end())
            return false;

        it->second.state = state;
        return true;
    }

    [[nodiscard]]
    bool eligible(
        std::string_view relay_id,
        const RelayHealthRegistry& health,
        std::chrono::steady_clock::time_point now,
        std::chrono::milliseconds maximum_age) const
    {
        const auto* relay = find(relay_id);

        const auto* observation = health.find(relay_id);

        return relay != nullptr &&
            relay->state == RelayAdministrativeState::enabled &&
            observation != nullptr &&
            observation->instance_id == relay->instance_id &&
            is_relay_usable(*observation, now, maximum_age);
    }

    [[nodiscard]]
    std::size_t size() const noexcept
    {
        return records_.size();
    }

    [[nodiscard]]
    std::vector<RelayRecord> snapshot() const
    {
        std::vector<RelayRecord> result;
        result.reserve(records_.size());

        for (const auto& entry : records_) {
            result.push_back(entry.second);
        }

        return result;
    }

private:
    std::unordered_map<std::string, RelayRecord> records_;
};

} // namespace aegis::control
