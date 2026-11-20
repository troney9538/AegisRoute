#pragma once

#include <string_view>

namespace aegis::persistence {

// SQLite configuration requirements for the experimental
// Control Plane persistent security-state database.
//
// These statements must be executed on an opened database
// connection before security-sensitive transactions begin.
//
// The implementation must verify their effective values.
//
// WAL mode requires an appropriate persistent local filesystem.
//
// synchronous=FULL requests durable WAL transaction commits,
// subject to operating-system, filesystem, and storage guarantees.
//
// A busy timeout is not permission to accept a report after
// database locking or transaction failure.
//
// These settings do not provide protection against malicious
// database rollback, filesystem tampering, or stolen credentials.

inline constexpr std::string_view sqlite_journal_mode_sql =
    "PRAGMA journal_mode=WAL;";

inline constexpr std::string_view sqlite_synchronous_sql =
    "PRAGMA synchronous=FULL;";

inline constexpr std::string_view sqlite_foreign_keys_sql =
    "PRAGMA foreign_keys=ON;";

inline constexpr std::string_view sqlite_busy_timeout_sql =
    "PRAGMA busy_timeout=5000;";

} // namespace aegis::persistence
