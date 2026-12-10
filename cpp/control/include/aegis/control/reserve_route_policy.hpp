#pragma once

#include <aegis/control/route_evaluation_service.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstdint>
#include <optional>
#include <string_view>

namespace aegis::control {

struct ReserveAuthorizationWindow {
    std::uint64_t inventory_generation{};
    std::uint64_t issued_at{};
    std::uint64_t expires_at{};
};

struct ReserveRouteApproval {
    std::uint64_t inventory_generation{};
    std::uint64_t expires_at{};
};

// The request carries an eight-byte big-endian inventory generation followed
// by one complete AGP2 route request. The reply carries generation and expiry.
inline constexpr std::array<std::uint8_t, 8> reserve_route_request{
    'A', 'G', 'V', '1', 1, 1, 0, 0
};

[[nodiscard]] inline std::array<std::uint8_t, 24> encode_reserve_route_reply(
    const std::optional<ReserveRouteApproval>& approval)
{
    std::array<std::uint8_t, 24> reply{'A', 'G', 'V', 'R', 1, 1, 0, 0};
    if (approval) {
        reply[5] = 0;
        for (std::size_t i = 0; i < 8; ++i) {
            const auto shift = (7 - i) * 8;
            reply[8 + i] = static_cast<std::uint8_t>(approval->inventory_generation >> shift);
            reply[16 + i] = static_cast<std::uint8_t>(approval->expires_at >> shift);
        }
    }
    return reply;
}

[[nodiscard]] inline std::optional<ReserveAuthorizationWindow>
parse_reserve_authorization(std::string_view config)
{
    constexpr std::string_view version = "version=1\n";
    if (!config.starts_with(version))
        return std::nullopt;
    config.remove_prefix(version.size());

    const auto take_number = [&](std::string_view key, std::uint64_t& number) {
        if (!config.starts_with(key))
            return false;
        const auto newline = config.find('\n', key.size());
        if (newline == std::string_view::npos)
            return false;
        const auto* begin = config.data() + key.size();
        const auto* end = config.data() + newline;
        const auto parsed = std::from_chars(begin, end, number);
        if (parsed.ec != std::errc{} || parsed.ptr != end || number == 0)
            return false;
        config.remove_prefix(newline + 1);
        return true;
    };

    ReserveAuthorizationWindow window{};
    if (!take_number("inventory_generation=", window.inventory_generation) ||
        !take_number("issued_at=", window.issued_at) ||
        !take_number("expires_at=", window.expires_at) || !config.empty() ||
        window.expires_at <= window.issued_at ||
        window.expires_at - window.issued_at > 300) {
        return std::nullopt;
    }
    return window;
}

[[nodiscard]] inline std::optional<ReserveRouteApproval>
evaluate_reserve_route(
    const RouteEvaluationService& evaluation,
    const RouteCandidate& candidate,
    std::uint64_t requested_generation,
    const ReserveAuthorizationWindow& window,
    std::uint64_t now_unix,
    std::chrono::steady_clock::time_point now,
    std::chrono::milliseconds maximum_age)
{
    if (requested_generation == 0 ||
        requested_generation != evaluation.inventory_generation() ||
        requested_generation != window.inventory_generation ||
        window.issued_at == 0 || now_unix < window.issued_at ||
        now_unix >= window.expires_at ||
        window.expires_at - window.issued_at > 300 || maximum_age.count() <= 0 ||
        !evaluation.evaluate(candidate, now, maximum_age,
                             RouteOperatingMode::emergency).approved()) {
        return std::nullopt;
    }

    // Reserve carries only a deficit in distinct, currently usable primary
    // domains. Ordinary route selection can replace a failed relay locally.
    std::array<bool, 4> usable_primaries{};
    for (const auto& relay : evaluation.directory().snapshot()) {
        if (relay.domain >= RelayDomain::A && relay.domain <= RelayDomain::D &&
            !relay.instance_id.empty() && evaluation.directory().eligible(
                relay.relay_id, evaluation.health(), now, maximum_age)) {
            const auto slot = static_cast<std::size_t>(
                static_cast<char>(relay.domain) - 'A');
            usable_primaries[slot] = true;
        }
    }
    const auto available = static_cast<std::size_t>(
        std::count(usable_primaries.begin(), usable_primaries.end(), true));
    if (available >= candidate.relay_ids.size())
        return std::nullopt;

    std::size_t reserves = 0;
    for (const auto& id : candidate.relay_ids) {
        const auto* relay = evaluation.directory().find(id);
        if (relay == nullptr || relay->instance_id.empty() ||
            relay->domain < RelayDomain::A || relay->domain > RelayDomain::F) {
            return std::nullopt;
        }
        if (relay->domain == RelayDomain::E || relay->domain == RelayDomain::F)
            ++reserves;
    }
    if (reserves != candidate.relay_ids.size() - available)
        return std::nullopt;

    return ReserveRouteApproval{requested_generation, window.expires_at};
}

} // namespace aegis::control
