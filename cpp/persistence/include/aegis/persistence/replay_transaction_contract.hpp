#pragma once

#include <string_view>

namespace aegis::persistence {

// SQLite replay-state transaction contract.
//
// This describes the required behavior of the future SQLite
// implementation. It does not execute SQL or open a database.
//
// Precondition:
//   Signature, reporter identity, relay authorization,
//   epoch authorization, and timestamp freshness have been
//   validated through trusted mechanisms.
//
// IMPORTANT:
//   The final integrated implementation must coordinate epoch
//   authorization and replay acceptance transactionally.
//   Separate in-memory authorization checks are not sufficient
//   to prevent concurrent authorization changes.
//
// Transaction requirements:
//
// 1. Begin with BEGIN IMMEDIATE.
//
// 2. Read the stored high-water mark for the reporter and epoch.
//
// 3. Reject zero sequences, duplicates, and older sequences.
//
// 4. Insert or update the high-water mark using an eight-byte
//    big-endian BLOB.
//
// 5. Commit before reporting acceptance.
//
// 6. Return storage_error when a required database operation
//    fails or commit success cannot be established.
//
// 7. Roll back incomplete transactions where possible.
//
// 8. Do not treat a database lock, busy condition, corruption,
//    or unavailable storage as successful acceptance.
//
// 9. Configure and verify durability settings before enabling
//    the implementation for security-sensitive processing.
//
// 10. Treat rollback to an older database snapshot as a
//     separate security threat requiring trusted recovery
//     and rollback-detection controls.
//
// SQLite transaction atomicity does not independently establish
// that reporter authorization or epoch authorization is valid.

inline constexpr std::string_view replay_begin_transaction_sql =
    "BEGIN IMMEDIATE;";

inline constexpr std::string_view replay_commit_transaction_sql =
    "COMMIT;";

inline constexpr std::string_view replay_rollback_transaction_sql =
    "ROLLBACK;";

} // namespace aegis::persistence
