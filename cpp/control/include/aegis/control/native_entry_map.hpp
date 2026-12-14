#pragma once

#include <aegis/control/route_protocol_v2.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace aegis::control {

inline constexpr std::size_t native_entry_map_max_bytes = 8192;
inline constexpr std::size_t native_entry_map_max_rows = 18;

struct NativeEntryMapRow {
    std::string relay_id;
    std::string instance_id;
    std::uint16_t port{};
};

class NativeEntryMap final {
public:
    [[nodiscard]] std::uint64_t generation() const noexcept
    {
        return generation_;
    }

    [[nodiscard]] const NativeEntryMapRow* find(std::string_view relay_id) const noexcept
    {
        const auto found = std::find_if(rows_.begin(), rows_.end(), [relay_id](const auto& row) {
            return row.relay_id == relay_id;
        });
        return found == rows_.end() ? nullptr : &*found;
    }

    [[nodiscard]] std::optional<std::uint16_t> lookup(
        std::uint64_t generation, std::string_view relay_id, std::string_view instance_id) const noexcept
    {
        if (generation != generation_)
            return std::nullopt;
        const auto* row = find(relay_id);
        if (row == nullptr || row->instance_id != instance_id)
            return std::nullopt;
        return row->port;
    }

private:
    NativeEntryMap(std::uint64_t generation, std::vector<NativeEntryMapRow> rows)
        : generation_(generation), rows_(std::move(rows))
    {}

    friend std::optional<NativeEntryMap> parse_native_entry_map(std::string_view);
    friend NativeEntryMap native_primary_entry_map();

    std::uint64_t generation_;
    std::vector<NativeEntryMapRow> rows_;
};

namespace entry_map_detail {

[[nodiscard]] inline std::string_view take_line(std::string_view& text)
{
    const auto newline = text.find('\n');
    if (newline == std::string_view::npos)
        return {};
    const auto line = text.substr(0, newline);
    text.remove_prefix(newline + 1);
    return line;
}

[[nodiscard]] inline std::optional<std::uint64_t> positive_decimal(std::string_view text)
{
    if (text.empty() || text.front() < '1' || text.front() > '9')
        return std::nullopt;
    std::uint64_t number{};
    const auto* end = text.data() + text.size();
    const auto result = std::from_chars(text.data(), end, number);
    if (result.ec != std::errc{} || result.ptr != end)
        return std::nullopt;
    return number;
}

[[nodiscard]] inline bool valid_instance_id(std::string_view value)
{
    return !value.empty() && value.size() <= 128 &&
        std::all_of(value.begin(), value.end(), [](unsigned char ch) {
            return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '.';
        });
}

} // namespace entry_map_detail

[[nodiscard]] inline std::optional<NativeEntryMap> parse_native_entry_map(std::string_view text)
{
    using entry_map_detail::positive_decimal;
    using entry_map_detail::take_line;
    constexpr std::string_view generation_field = "generation=";
    constexpr std::string_view relay_field = "relay=";

    if (text.empty() || text.size() > native_entry_map_max_bytes || text.back() != '\n' ||
        take_line(text) != "version=1")
        return std::nullopt;

    const auto generation_line = take_line(text);
    if (!generation_line.starts_with(generation_field))
        return std::nullopt;
    const auto generation = positive_decimal(generation_line.substr(generation_field.size()));
    if (!generation || text.empty())
        return std::nullopt;

    std::vector<NativeEntryMapRow> rows;
    while (!text.empty()) {
        auto line = take_line(text);
        if (!line.starts_with(relay_field) || rows.size() == native_entry_map_max_rows)
            return std::nullopt;
        line.remove_prefix(relay_field.size());
        const auto first = line.find(',');
        if (first == std::string_view::npos)
            return std::nullopt;
        const auto second = line.find(',', first + 1);
        if (second == std::string_view::npos)
            return std::nullopt;

        std::string relay_id(line.substr(0, first));
        const auto instance_id = line.substr(first + 1, second - first - 1);
        const auto port = positive_decimal(line.substr(second + 1));
        if (!protocol::valid_relay_id(relay_id) || !entry_map_detail::valid_instance_id(instance_id) ||
            !port || *port > std::numeric_limits<std::uint16_t>::max())
            return std::nullopt;

        const auto entry_port = static_cast<std::uint16_t>(*port);
        if (std::any_of(rows.begin(), rows.end(), [&](const auto& row) {
            return row.relay_id == relay_id || row.port == entry_port;
        }))
            return std::nullopt;
        rows.push_back({std::move(relay_id), std::string(instance_id), entry_port});
    }
    return NativeEntryMap(*generation, std::move(rows));
}

[[nodiscard]] inline NativeEntryMap native_primary_entry_map()
{
    constexpr std::array<std::string_view, 12> relays{
        "A1-STAGED", "A2-STAGED", "A3-STAGED", "B1-STAGED", "B2-STAGED", "B3-STAGED",
        "C1", "C2", "C3", "D1", "D2", "D3",
    };
    std::vector<NativeEntryMapRow> rows;
    rows.reserve(relays.size());
    for (std::size_t index = 0; index < relays.size(); ++index) {
        std::string relay_id(relays[index]);
        const auto instance = "native-" + relay_id + "-v1";
        rows.push_back({std::move(relay_id), instance, static_cast<std::uint16_t>(17310 + index)});
    }
    return NativeEntryMap(1, std::move(rows));
}

} // namespace aegis::control
