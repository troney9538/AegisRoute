#pragma once

#include <string_view>

namespace aegis::persistence {

// Initial SQLite schema for durable replay-state tracking.
//
// Sequence numbers are stored as exactly eight big-endian bytes.
//
// SQLite INTEGER is signed 64-bit and cannot represent the full
// std::uint64_t range.
//
// Fixed-width big-endian encoding preserves unsigned numeric
// ordering under bytewise comparison.
//
// This schema does not yet implement reporter authorization,
// epoch authorization, or rollback-resistant recovery.
//
// Database creation and migration must occur only through
// an explicitly controlled initialization process.

inline constexpr std::string_view replay_schema_v1 = R"SQL(
CREATE TABLE IF NOT EXISTS health_report_replay_state (
    reporter_id TEXT NOT NULL,
    reporting_epoch TEXT NOT NULL,

    highest_sequence BLOB NOT NULL
        CHECK (
            typeof(highest_sequence) = 'blob'
            AND length(highest_sequence) = 8
        ),

    PRIMARY KEY (reporter_id, reporting_epoch),

    CHECK (length(reporter_id) > 0),
    CHECK (length(reporting_epoch) > 0)
) WITHOUT ROWID;
)SQL";

} // namespace aegis::persistence
