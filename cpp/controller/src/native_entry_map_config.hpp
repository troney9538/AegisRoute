#pragma once

#include <aegis/control/native_client_pin.hpp>
#include <aegis/control/native_entry_map.hpp>
#include <cstdlib>

namespace aegis::controller {

[[nodiscard]] inline std::optional<control::NativeEntryMap> load_native_entry_map()
{
    const auto* configured = std::getenv("AEGIS_NATIVE_ENTRY_MAP");
    if (configured == nullptr)
        return control::native_primary_entry_map();

    std::vector<std::uint8_t> bytes;
    if (!control::read_native_root_file(configured, control::native_entry_map_max_bytes, bytes))
        return std::nullopt;
    return control::parse_native_entry_map(
        std::string_view{reinterpret_cast<const char*>(bytes.data()), bytes.size()});
}

} // namespace aegis::controller
