#pragma once

#include <string_view>

namespace aegis::persistence {

// Schema V2 adds durable authorization and epoch history.
//
// This SQL is applied only by an explicit migration tool.
// The existing V1 replay-state table is preserved.
//
// Authorization changes and replay acceptance must later
// use coordinated SQLite transactions.
//
// Database rollback detection remains a separate requirement.

inline constexpr std::string_view replay_schema_v2_migration = R"SQL(

CREATE TABLE health_report_relay_authorization (
    reporter_id TEXT NOT NULL,
    relay_id TEXT NOT NULL,
    PRIMARY KEY (reporter_id, relay_id),
    CHECK (length(reporter_id) > 0),
    CHECK (length(relay_id) > 0)
) WITHOUT ROWID;

CREATE TABLE health_report_epoch_history (
    reporter_id TEXT NOT NULL,
    reporting_epoch TEXT NOT NULL,
    issued_at_unix_ms INTEGER NOT NULL
        CHECK (issued_at_unix_ms > 0),
    revoked_at_unix_ms INTEGER
        CHECK (
            revoked_at_unix_ms IS NULL OR
            revoked_at_unix_ms >= issued_at_unix_ms
        ),
    PRIMARY KEY (reporter_id, reporting_epoch),
    CHECK (length(reporter_id) > 0),
    CHECK (length(reporting_epoch) > 0)
) WITHOUT ROWID;

CREATE UNIQUE INDEX health_report_one_active_epoch
ON health_report_epoch_history (reporter_id)
WHERE revoked_at_unix_ms IS NULL;

)SQL";

} // namespace aegis::persistence
