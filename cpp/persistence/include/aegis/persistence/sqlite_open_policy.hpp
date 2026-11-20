#pragma once

#include <cstdint>

namespace aegis::persistence {

// Security-sensitive database opening policy.
//
// Normal operation must never silently create a fresh database
// when persistent replay state is missing.
//
// Provisioning is a separate, explicitly authorized operation.
// Selecting provisioning mode does not itself authorize database
// creation; the future initializer must validate the target,
// storage location, and provisioning authorization.
//
// Neither mode permits automatic replacement of corrupt,
// incompatible, or unexpectedly empty existing security state.
enum class SqliteOpenPolicy : std::uint8_t {
    existing_only,
    explicit_provisioning
};

// SQLite opening flags are deliberately not embedded here.
//
// The future connection manager must translate the selected
// policy into appropriate sqlite3_open_v2() flags and enforce
// the remaining initialization and validation requirements.

} // namespace aegis::persistence
