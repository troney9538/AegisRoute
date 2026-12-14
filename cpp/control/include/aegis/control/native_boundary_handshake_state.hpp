#pragma once

#include <aegis/control/native_boundary_challenge.hpp>
#include <aegis/control/native_boundary_confirmation.hpp>

#include <chrono>
#include <optional>
#include <utility>

namespace aegis::control {

enum class NativeBoundaryHandshakePhase {
    idle,
    challenged,
    peer_authenticated,
    relay_confirmed,
    established,
    closed
};

class NativeBoundaryHandshakeState final {
public:
    using Clock = std::chrono::steady_clock;
    using Phase = NativeBoundaryHandshakePhase;
    using Role = NativeBoundaryConfirmationRole;

    NativeBoundaryHandshakeState() = default;

    NativeBoundaryHandshakeState(
        const NativeBoundaryHandshakeState&) = delete;

    NativeBoundaryHandshakeState& operator=(
        const NativeBoundaryHandshakeState&) = delete;

    ~NativeBoundaryHandshakeState()
    {
        close();
    }

    [[nodiscard]]
    Phase phase() const noexcept
    {
        return phase_;
    }

    [[nodiscard]]
    std::optional<NativeBoundaryChallenge> begin(
        Clock::time_point now)
    {
        if (phase_ != Phase::idle) {
            close();
            return std::nullopt;
        }

        auto challenge = challenge_state_.issue(now);

        if (!challenge) {
            close();
            return std::nullopt;
        }

        challenge_ = *challenge;
        started_ = now;
        deadline_ = now + std::chrono::seconds{10};
        phase_ = Phase::challenged;

        return challenge;
    }

    [[nodiscard]]
    bool authenticate_boundary(
        const SignedNativeTerminalAuthorization& authorization,
        const NativeTerminalTrustContext& trusted,
        std::uint64_t expected_circuit_id,
        ExtensionGrantDirection expected_direction,
        const crypto::HybridPublicKeys& trusted_boundary_keys,
        std::span<const std::uint8_t> handshake,
        const crypto::HybridSignature& signature,
        const crypto::X25519SharedSecret& classical,
        const crypto::MlKem768SharedSecret& pq,
        std::uint64_t wall_now,
        Clock::time_point now)
    {
        if (phase_ != Phase::challenged ||
            !within_deadline(now)) {
            close();
            return false;
        }

        if (!challenge_state_.authenticate(
                authorization,
                trusted,
                expected_circuit_id,
                expected_direction,
                trusted_boundary_keys,
                handshake,
                signature,
                wall_now,
                now)) {
            close();
            return false;
        }

        if (!compute_native_boundary_transcript_hash(
                authorization.binding,
                challenge_,
                handshake,
                transcript_) ||
            !derive_native_boundary_traffic_keys(
                classical, pq, transcript_, keys_)) {
            close();
            return false;
        }

        OPENSSL_cleanse(
            challenge_.data(), challenge_.size());

        phase_ = Phase::peer_authenticated;
        return true;
    }

    [[nodiscard]]
    bool confirm_relay(
        const NativeBoundaryConfirmation& boundary_proof,
        Clock::time_point now,
        NativeBoundaryConfirmation& output)
    {
        if (phase_ != Phase::peer_authenticated ||
            !within_deadline(now) ||
            !verify_native_boundary_confirmation(
                keys_.confirmation,
                transcript_,
                Role::boundary,
                boundary_proof) ||
            !make_native_boundary_confirmation(
                keys_.confirmation,
                transcript_,
                Role::relay,
                output)) {
            close();
            return false;
        }

        phase_ = Phase::relay_confirmed;
        return true;
    }

    [[nodiscard]]
    bool finish(
        const NativeBoundaryConfirmation& acknowledgment,
        Clock::time_point now)
    {
        if (phase_ != Phase::relay_confirmed ||
            !within_deadline(now) ||
            !verify_native_boundary_confirmation(
                keys_.confirmation,
                transcript_,
                Role::acknowledgment,
                acknowledgment)) {
            close();
            return false;
        }

        OPENSSL_cleanse(
            keys_.confirmation.data(),
            keys_.confirmation.size());

        phase_ = Phase::established;
        return true;
    }

    // Transfer traffic-key ownership exactly once.
    // The receiving transport must enforce nonce,
    // sequence, lifetime and revocation policies.

    [[nodiscard]]
    bool take_traffic_keys(
        NativeBoundaryTrafficKeys& output)
    {
        if (phase_ != Phase::established) {
            close();
            return false;
        }

        output = std::move(keys_);
        close();

        return true;
    }

    void close() noexcept
    {
        challenge_state_.invalidate();

        OPENSSL_cleanse(
            challenge_.data(), challenge_.size());

        OPENSSL_cleanse(
            transcript_.data(), transcript_.size());

        OPENSSL_cleanse(
            keys_.relay_to_boundary.data(),
            keys_.relay_to_boundary.size());

        OPENSSL_cleanse(
            keys_.boundary_to_relay.data(),
            keys_.boundary_to_relay.size());

        OPENSSL_cleanse(
            keys_.confirmation.data(),
            keys_.confirmation.size());

        phase_ = Phase::closed;
    }

private:
    [[nodiscard]]
    bool within_deadline(
        Clock::time_point now) const noexcept
    {
        return now >= started_ && now < deadline_;
    }

    Phase phase_{Phase::idle};

    NativeBoundaryChallengeState challenge_state_{};
    NativeBoundaryChallenge challenge_{};

    crypto::HybridTranscriptHash transcript_{};
    NativeBoundaryTrafficKeys keys_{};

    Clock::time_point started_{};
    Clock::time_point deadline_{};
};

} // namespace aegis::control
