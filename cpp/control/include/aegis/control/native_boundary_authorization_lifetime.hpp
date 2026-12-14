#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <optional>
#include <utility>

namespace aegis::control {

struct NativeBoundaryAuthorizationLifetime {
    using Clock = std::chrono::steady_clock;
    using WallClock = std::function<std::uint64_t()>;
    using AuthorizationCheck = std::function<bool()>;

    Clock::time_point deadline;
    AuthorizationCheck check;
};

[[nodiscard]]
inline std::optional<NativeBoundaryAuthorizationLifetime>
make_native_boundary_authorization_lifetime(
    std::uint64_t signed_expiry,
    NativeBoundaryAuthorizationLifetime::Clock::time_point
        requested_expiry,
    const NativeBoundaryAuthorizationLifetime::WallClock&
        wall_clock,
    NativeBoundaryAuthorizationLifetime::AuthorizationCheck
        authorization)
{
    using Clock = NativeBoundaryAuthorizationLifetime::Clock;

    try {
        if (!wall_clock || !authorization)
            return std::nullopt;

        const auto mono = Clock::now();
        const auto wall = wall_clock();

        if (wall == 0 ||
            signed_expiry <= wall ||
            requested_expiry <= mono ||
            !authorization())
            return std::nullopt;

        const auto remaining = signed_expiry - wall;

        // Existing terminal authorization policy:
        // maximum remaining lifetime of 60 seconds.

        if (remaining > 60)
            return std::nullopt;

        const auto signed_deadline =
            mono + std::chrono::seconds{remaining};

        const auto deadline =
            requested_expiry < signed_deadline
                ? requested_expiry
                : signed_deadline;

        auto guarded = [
            wall_clock,
            authorization = std::move(authorization),
            signed_expiry,
            initial_wall = wall,
            deadline
        ]() -> bool {
            try {
                if (Clock::now() >= deadline)
                    return false;

                const auto current = wall_clock();

                return current != 0 &&
                       current >= initial_wall &&
                       current < signed_expiry &&
                       authorization();

            } catch (...) {
                return false;
            }
        };

        return NativeBoundaryAuthorizationLifetime{
            deadline,
            std::move(guarded)
        };

    } catch (...) {
        return std::nullopt;
    }
}

} // namespace aegis::control
