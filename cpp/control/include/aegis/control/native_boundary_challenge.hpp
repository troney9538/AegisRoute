#pragma once

#include <aegis/control/native_boundary_peer_proof.hpp>
#include <openssl/rand.h>
#include <openssl/crypto.h>

#include <chrono>
#include <optional>

namespace aegis::control {

class NativeBoundaryChallengeState final {
public:
    using Clock = std::chrono::steady_clock;

    NativeBoundaryChallengeState() = default;

    NativeBoundaryChallengeState(
        const NativeBoundaryChallengeState&) = delete;

    NativeBoundaryChallengeState& operator=(
        const NativeBoundaryChallengeState&) = delete;

    ~NativeBoundaryChallengeState()
    {
        invalidate();
    }

    [[nodiscard]]
    std::optional<NativeBoundaryChallenge> issue(
        Clock::time_point now,
        std::chrono::seconds lifetime =
            std::chrono::seconds{10})
    {
        if (issued_ ||
            lifetime <= std::chrono::seconds{0} ||
            lifetime > std::chrono::seconds{60}) {
            return std::nullopt;
        }

        issued_ = true;

        if (RAND_bytes(
                challenge_.data(),
                static_cast<int>(challenge_.size())) != 1 ||
            std::all_of(
                challenge_.begin(),
                challenge_.end(),
                [](std::uint8_t value) {
                    return value == 0;
                })) {
            invalidate();
            return std::nullopt;
        }

        issued_at_ = now;
        expires_at_ = now + lifetime;
        pending_ = true;

        return challenge_;
    }

    [[nodiscard]]
    bool pending(Clock::time_point now) const noexcept
    {
        return pending_ &&
               now >= issued_at_ &&
               now < expires_at_;
    }

    [[nodiscard]]
    bool authenticate(
        const SignedNativeTerminalAuthorization& authorization,
        const NativeTerminalTrustContext& trusted,
        std::uint64_t expected_circuit_id,
        ExtensionGrantDirection expected_direction,
        const crypto::HybridPublicKeys& trusted_boundary_keys,
        std::span<const std::uint8_t> expected_transcript,
        const crypto::HybridSignature& signature,
        std::uint64_t wall_now,
        Clock::time_point monotonic_now)
    {
        if (!pending(monotonic_now)) {
            invalidate();
            return false;
        }

        // Consume before verification, including failed attempts.
        pending_ = false;

        const bool verified =
            verify_native_boundary_peer_proof(
                authorization,
                trusted,
                expected_circuit_id,
                expected_direction,
                trusted_boundary_keys,
                challenge_,
                expected_transcript,
                signature,
                wall_now);

        invalidate();

        return verified;
    }

    void invalidate() noexcept
    {
        OPENSSL_cleanse(
            challenge_.data(),
            challenge_.size());

        pending_ = false;
        issued_ = true;
    }

private:
    NativeBoundaryChallenge challenge_{};
    Clock::time_point issued_at_{};
    Clock::time_point expires_at_{};

    bool issued_{false};
    bool pending_{false};
};

} // namespace aegis::control
