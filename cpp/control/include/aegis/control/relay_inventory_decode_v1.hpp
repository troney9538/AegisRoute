#pragma once

#include <aegis/control/signed_relay_inventory_v1.hpp>

#include <algorithm>
#include <span>

namespace aegis::control {

[[nodiscard]] inline bool decode_relay_inventory_v1(
    std::span<const std::uint8_t> bytes,
    RelayInventorySnapshot& output)
{
    constexpr std::size_t max_relays = 1024;
    constexpr std::size_t max_field_bytes = 128;

    constexpr std::string_view domain = "AegisRoute/DirectoryInventory/v1";
    std::vector<std::uint8_t> encoded_domain{};
    if (!detail::append_string(encoded_domain, domain) ||
        encoded_domain.size() <= domain.size() ||
        bytes.size() < encoded_domain.size() ||
        !std::equal(encoded_domain.begin(), encoded_domain.end(), bytes.begin()))
        return false;

    const auto length_width = encoded_domain.size() - domain.size();
    if (length_width > sizeof(std::uint64_t))
        return false;
    bytes = bytes.subspan(encoded_domain.size());

    const auto read_number = [&bytes](std::size_t width, std::uint64_t& value) {
        if (bytes.size() < width)
            return false;
        value = 0;
        for (const auto byte : bytes.first(width))
            value = (value << 8U) | byte;
        bytes = bytes.subspan(width);
        return true;
    };

    const auto read_field = [&](std::string& field) {
        std::uint64_t length{};
        if (!read_number(length_width, length) ||
            length > max_field_bytes || length > bytes.size())
            return false;
        const auto size = static_cast<std::size_t>(length);
        field.assign(reinterpret_cast<const char*>(bytes.data()), size);
        bytes = bytes.subspan(size);
        return true;
    };

    RelayInventorySnapshot candidate{};
    std::uint64_t count{};
    if (!read_number(8, candidate.generation) || candidate.generation == 0 ||
        !read_number(4, count) || count > max_relays)
        return false;

    candidate.relays.reserve(static_cast<std::size_t>(count));
    for (std::uint64_t index = 0; index < count; ++index) {
        RelayRecord relay{};
        if (!read_field(relay.relay_id) || relay.relay_id.empty() ||
            !read_field(relay.instance_id) || relay.instance_id.empty() ||
            !read_field(relay.ipv4_address) || !read_field(relay.ipv6_address) ||
            (relay.ipv4_address.empty() && relay.ipv6_address.empty()) ||
            bytes.size() < 2)
            return false;

        if (bytes[0] < 'A' || bytes[0] > 'F' ||
            bytes[1] > static_cast<std::uint8_t>(RelayAdministrativeState::disabled))
            return false;

        relay.domain = static_cast<RelayDomain>(bytes[0]);
        relay.state = static_cast<RelayAdministrativeState>(bytes[1]);
        bytes = bytes.subspan(2);
        candidate.relays.push_back(std::move(relay));
    }

    if (!bytes.empty())
        return false;

    output = std::move(candidate);
    return true;
}

} // namespace aegis::control
