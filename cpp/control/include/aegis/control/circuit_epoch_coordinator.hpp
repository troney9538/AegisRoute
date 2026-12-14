#pragma once

#include <cstdint>
#include <limits>
#include <string>
#include <utility>

namespace aegis::control {

enum class CircuitSecurityState {
    pending,
    active,
    quarantined,
    replacement_pending,
    rekey_pending,
    verification_pending,
    retired
};

enum class CircuitTransitionResult {
    applied,
    invalid_state,
    invalid_epoch,
    verification_required,
    invalid_circuit
};

class CircuitEpochCoordinator {
public:
    explicit CircuitEpochCoordinator(std::string circuit_id)
        : circuit_id_(std::move(circuit_id))
    {
    }

    // Internal transition only: verification must originate
    // from trusted Policy and cryptographic components.
    [[nodiscard]] CircuitTransitionResult activate_initial(
        bool route_verified,
        bool crypto_verified)
    {
        if (circuit_id_.empty()) {
            return CircuitTransitionResult::invalid_circuit;
        }

        if (state_ != CircuitSecurityState::pending) {
            return CircuitTransitionResult::invalid_state;
        }

        if (!route_verified || !crypto_verified) {
            return CircuitTransitionResult::verification_required;
        }

        if (epoch_ != 0) {
            return CircuitTransitionResult::invalid_epoch;
        }

        epoch_ = 1;
        state_ = CircuitSecurityState::active;
        return CircuitTransitionResult::applied;
    }

    [[nodiscard]] CircuitTransitionResult quarantine()
    {
        if (circuit_id_.empty()) {
            return CircuitTransitionResult::invalid_circuit;
        }

        if (state_ != CircuitSecurityState::active &&
            state_ != CircuitSecurityState::replacement_pending &&
            state_ != CircuitSecurityState::rekey_pending &&
            state_ != CircuitSecurityState::verification_pending) {
            return CircuitTransitionResult::invalid_state;
        }

        state_ = CircuitSecurityState::quarantined;
        return CircuitTransitionResult::applied;
    }

    [[nodiscard]] CircuitTransitionResult begin_replacement()
    {
        if (state_ != CircuitSecurityState::quarantined) {
            return CircuitTransitionResult::invalid_state;
        }

        state_ = CircuitSecurityState::replacement_pending;
        return CircuitTransitionResult::applied;
    }

    [[nodiscard]] CircuitTransitionResult route_selected(
        bool policy_approved)
    {
        if (state_ != CircuitSecurityState::replacement_pending) {
            return CircuitTransitionResult::invalid_state;
        }

        if (!policy_approved) {
            return CircuitTransitionResult::verification_required;
        }

        state_ = CircuitSecurityState::rekey_pending;
        return CircuitTransitionResult::applied;
    }

    [[nodiscard]] CircuitTransitionResult key_exchange_completed(
        bool authenticated,
        bool fresh_keys)
    {
        if (state_ != CircuitSecurityState::rekey_pending) {
            return CircuitTransitionResult::invalid_state;
        }

        if (!authenticated || !fresh_keys) {
            return CircuitTransitionResult::verification_required;
        }

        state_ = CircuitSecurityState::verification_pending;
        return CircuitTransitionResult::applied;
    }

    [[nodiscard]] CircuitTransitionResult activate_replacement(
        bool route_verified,
        bool crypto_verified)
    {
        if (state_ != CircuitSecurityState::verification_pending) {
            return CircuitTransitionResult::invalid_state;
        }

        if (!route_verified || !crypto_verified) {
            return CircuitTransitionResult::verification_required;
        }

        if (epoch_ == std::numeric_limits<std::uint64_t>::max()) {
            return CircuitTransitionResult::invalid_epoch;
        }

        ++epoch_;
        state_ = CircuitSecurityState::active;
        return CircuitTransitionResult::applied;
    }

    [[nodiscard]] CircuitSecurityState state() const noexcept
    {
        return state_;
    }

    [[nodiscard]] std::uint64_t epoch() const noexcept
    {
        return epoch_;
    }

    [[nodiscard]] bool traffic_permitted() const noexcept
    {
        return state_ == CircuitSecurityState::active;
    }

    [[nodiscard]] const std::string& circuit_id() const noexcept
    {
        return circuit_id_;
    }

private:
    std::string circuit_id_;
    CircuitSecurityState state_{CircuitSecurityState::pending};
    std::uint64_t epoch_{0};
};

} // namespace aegis::control
