#pragma once

#include <cstdint>

namespace aegis::persistence {

// Results for controlled SQLite security-state initialization.
//
// A failure result must never authorize replay-state acceptance.
//
// These values describe initialization outcomes; they do not
// implement database opening, provisioning, or recovery.
enum class SqliteInitializationResult : std::uint8_t {
    success,

    // The supplied path or storage location is unacceptable.
    invalid_path,

    // Normal operation requires an existing database.
    database_missing,

    // Opening the SQLite database failed.
    open_failed,

    // Required SQLite durability settings could not be
    // established and verified.
    configuration_failed,

    // The expected schema is missing, incompatible, or invalid.
    schema_invalid,

    // Database integrity or persistent security-state
    // validation failed.
    integrity_failed,

    // The connection is already active or cannot safely
    // transition to another lifecycle state.
    invalid_lifecycle
};

} // namespace aegis::persistence
