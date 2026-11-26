#include <aegis/control/service_identity.hpp>

#include <array>
#include <cassert>
#include <cstdint>
#include <iostream>
#include <string_view>

int main()
{
    using aegis::control::ServiceRole;
    using aegis::control::control_services;
    using aegis::control::find_service;

    static_assert(control_services.size() == 4);

    constexpr std::array expected_roles{
        ServiceRole::controller,
        ServiceRole::directory,
        ServiceRole::trust,
        ServiceRole::policy
    };

    constexpr std::array<std::string_view, 4> expected_names{
        "aegis-controller",
        "aegis-directory",
        "aegis-trust",
        "aegis-policy"
    };

    constexpr std::array<std::string_view, 4> expected_ipv4{
        "10.60.100.10",
        "10.60.100.20",
        "10.60.100.30",
        "10.60.100.40"
    };

    constexpr std::array<std::string_view, 4> expected_ipv6{
        "fd86:60ae:8e6a:a0::10",
        "fd86:60ae:8e6a:a0::20",
        "fd86:60ae:8e6a:a0::30",
        "fd86:60ae:8e6a:a0::40"
    };

    for (std::size_t i = 0; i < control_services.size(); ++i) {
        const auto* service = find_service(expected_roles[i]);

        assert(service != nullptr);
        assert(service == &control_services[i]);
        assert(service->name == expected_names[i]);
        assert(service->ipv4_address == expected_ipv4[i]);
        assert(service->ipv6_address == expected_ipv6[i]);

        for (std::size_t j = i + 1; j < control_services.size(); ++j) {
            assert(service->role != control_services[j].role);
            assert(service->name != control_services[j].name);
            assert(service->ipv4_address != control_services[j].ipv4_address);
            assert(service->ipv6_address != control_services[j].ipv6_address);
        }
    }

    const auto invalid_role = static_cast<ServiceRole>(
        static_cast<std::uint8_t>(255)
    );

    assert(find_service(invalid_role) == nullptr);

    std::cout
        << "Control Plane service identity tests passed\n";

    return 0;
}
