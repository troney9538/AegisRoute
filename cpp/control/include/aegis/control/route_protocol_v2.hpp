#pragma once

#include <array>
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace aegis::control::protocol {

inline constexpr std::size_t header_size = 8;
inline constexpr std::size_t relay_slot_size = 32;
inline constexpr std::size_t minimum_hops = 3;
inline constexpr std::size_t maximum_hops = 4;

inline constexpr std::array<std::uint8_t, 4> request_magic{
    'A', 'G', 'P', '2'
};

inline constexpr std::array<std::uint8_t, 4> response_magic{
    'A', 'G', 'P', 'R'
};

struct DecodedRoute {
    std::vector<std::string> relay_ids;
};

[[nodiscard]] inline bool valid_relay_id(
    const std::string& id)
{
    if (id.empty() || id.size() >= relay_slot_size)
        return false;

    for (unsigned char c : id) {
        if (!((c >= 'a' && c <= 'z') ||
              (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') ||
              c == '-' || c == '_')) {
            return false;
        }
    }

    return true;
}

[[nodiscard]] inline bool valid_route(
    const std::vector<std::string>& ids)
{
    if (ids.size() < minimum_hops ||
        ids.size() > maximum_hops) {
        return false;
    }

    for (std::size_t i = 0; i < ids.size(); ++i) {
        if (!valid_relay_id(ids[i]))
            return false;

        for (std::size_t j = 0; j < i; ++j) {
            if (ids[i] == ids[j])
                return false;
        }
    }

    return true;
}

[[nodiscard]] inline std::vector<std::uint8_t> encode_request(
    const std::vector<std::string>& ids)
{
    if (!valid_route(ids))
        return {};

    std::vector<std::uint8_t> bytes(
        header_size + ids.size() * relay_slot_size, 0);

    std::copy(
        request_magic.begin(),
        request_magic.end(),
        bytes.begin());

    bytes[4] = 2;
    bytes[5] = 1;
    bytes[6] = static_cast<std::uint8_t>(ids.size());
    bytes[7] = 0;

    for (std::size_t i = 0; i < ids.size(); ++i) {
        std::copy(
            ids[i].begin(),
            ids[i].end(),
            bytes.begin() + static_cast<std::ptrdiff_t>(
                header_size + i * relay_slot_size));
    }

    return bytes;
}

[[nodiscard]] inline bool decode_request(
    std::span<const std::uint8_t> bytes,
    DecodedRoute& output)
{
    if (bytes.size() < header_size)
        return false;

    if (!std::equal(
            request_magic.begin(),
            request_magic.end(),
            bytes.begin())) {
        return false;
    }

    if (bytes[4] != 2 ||
        bytes[5] != 1 ||
        bytes[7] != 0) {
        return false;
    }

    const auto count = static_cast<std::size_t>(bytes[6]);

    if (count < minimum_hops ||
        count > maximum_hops) {
        return false;
    }

    if (bytes.size() !=
        header_size + count * relay_slot_size) {
        return false;
    }

    std::vector<std::string> ids;
    ids.reserve(count);

    for (std::size_t i = 0; i < count; ++i) {
        const auto slot = bytes.subspan(
            header_size + i * relay_slot_size,
            relay_slot_size);

        const auto zero = std::find(
            slot.begin(), slot.end(), std::uint8_t{0});

        if (zero == slot.begin() || zero == slot.end())
            return false;

        if (!std::all_of(
                zero, slot.end(),
                [](std::uint8_t c) { return c == 0; })) {
            return false;
        }

        std::string id;
        for (auto it = slot.begin(); it != zero; ++it)
            id.push_back(static_cast<char>(*it));

        ids.push_back(std::move(id));
    }

    if (!valid_route(ids))
        return false;

    output.relay_ids = std::move(ids);
    return true;
}

[[nodiscard]] inline std::array<std::uint8_t, 8> encode_response(
    std::uint8_t decision)
{
    return {
        'A', 'G', 'P', 'R',
        2, 1, decision, 0
    };
}

[[nodiscard]] inline bool decode_response(
    std::span<const std::uint8_t> bytes,
    std::uint8_t& decision)
{
    if (bytes.size() != 8)
        return false;

    if (!std::equal(
            response_magic.begin(),
            response_magic.end(),
            bytes.begin())) {
        return false;
    }

    if (bytes[4] != 2 ||
        bytes[5] != 1 ||
        bytes[7] != 0) {
        return false;
    }

    decision = bytes[6];
    return true;
}

} // namespace aegis::control::protocol
