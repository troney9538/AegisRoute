#pragma once

#include "native_circuit_data.hpp"

#include <aegis/protocol/cell.hpp>
#include <aegis/crypto/hop_key.hpp>

#include <array>
#include <cstdint>
#include <functional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace aegis::client {

struct NativeClientHopPlan {
    std::string relay_id{};
    aegis::common::CircuitId circuit_id{};

    // Signed grant from the preceding relay to this relay.
    std::vector<std::uint8_t> incoming_grant{};

    bool terminal{false};
};

using NativeClientAdmission = std::function<bool(
    const std::string&,
    aegis::common::CircuitId,
    std::span<const std::uint8_t>,
    std::vector<std::uint8_t>&)>;

[[nodiscard]] inline bool valid_native_client_plan(
    std::span<const NativeClientHopPlan> plan)
{
    if (plan.size() < 3 || plan.size() > 4)
        return false;

    for (std::size_t i = 0; i < plan.size(); ++i) {
        const auto& hop = plan[i];

        if (hop.relay_id.empty() ||
            hop.relay_id.size() > 32 ||
            hop.relay_id.find_first_not_of(
                "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                "abcdefghijklmnopqrstuvwxyz"
                "0123456789-_") != std::string::npos ||
            hop.circuit_id == 0 ||
            hop.terminal != (i + 1 == plan.size()) ||
            (i == 0 && !hop.incoming_grant.empty()) ||
            (i != 0 && hop.incoming_grant.empty()) ||
            hop.incoming_grant.size() > 4608) {

            return false;
        }

        for (std::size_t j = 0; j < i; ++j) {
            if (hop.relay_id == plan[j].relay_id ||
                hop.circuit_id == plan[j].circuit_id) {
                return false;
            }
        }
    }

    return true;
}

// Owns the established circuit and its data-encryption keys.
// An establishment attempt is single-use, including failures.
class NativeClientEstablishedCircuit {
public:
    NativeClientEstablishedCircuit() = default;

    NativeClientEstablishedCircuit(
        const NativeClientEstablishedCircuit&) = delete;

    NativeClientEstablishedCircuit& operator=(
        const NativeClientEstablishedCircuit&) = delete;

    NativeClientEstablishedCircuit(
        NativeClientEstablishedCircuit&&) = delete;

    NativeClientEstablishedCircuit& operator=(
        NativeClientEstablishedCircuit&&) = delete;

    template<typename Establish>
    [[nodiscard]] bool establish(
        std::span<const NativeClientHopPlan> plan,
        const Establish& establish_hops)
    {
        if (attempted_)
            return false;

        attempted_ = true;

        if (!valid_native_client_plan(plan))
            return false;

        std::vector<NativeDataHop> established{};

        try {
            if (!establish_hops(plan, established) ||
                established.size() != plan.size()) {
                return false;
            }

            for (std::size_t i = 0;
                 i < established.size(); ++i) {

                if (established[i].relay_id !=
                        plan[i].relay_id ||
                    established[i].circuit_id !=
                        plan[i].circuit_id) {
                    return false;
                }
            }

            return data_.initialize(
                std::move(established));

        } catch (...) {
            return false;
        }
    }

    [[nodiscard]] bool active() const noexcept
    {
        return data_.active();
    }

    [[nodiscard]] NativeCircuitData& data() noexcept
    {
        return data_;
    }

private:
    bool attempted_{false};
    NativeCircuitData data_{};
};

} // namespace aegis::client
