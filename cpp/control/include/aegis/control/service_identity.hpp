#pragma once

#include <array>
#include <cstdint>
#include <string_view>

namespace aegis::control {

enum class ServiceRole : std::uint8_t {
    controller = 1,
    directory = 2,
    trust = 3,
    policy = 4
};

struct ServiceIdentity {
    ServiceRole role;
    std::string_view name;
    std::string_view ipv4_address;
    std::string_view ipv6_address;
};

inline constexpr std::array<ServiceIdentity, 4>
    control_services{{
        {
            ServiceRole::controller,
            "aegis-controller",
            "10.60.100.10",
            "fd86:60ae:8e6a:a0::10"
        },
        {
            ServiceRole::directory,
            "aegis-directory",
            "10.60.100.20",
            "fd86:60ae:8e6a:a0::20"
        },
        {
            ServiceRole::trust,
            "aegis-trust",
            "10.60.100.30",
            "fd86:60ae:8e6a:a0::30"
        },
        {
            ServiceRole::policy,
            "aegis-policy",
            "10.60.100.40",
            "fd86:60ae:8e6a:a0::40"
        }
    }};

[[nodiscard]]
constexpr const ServiceIdentity* find_service(
    ServiceRole role) noexcept
{
    for (const auto& service : control_services) {
        if (service.role == role) {
            return &service;
        }
    }

    return nullptr;
}

} // namespace aegis::control
