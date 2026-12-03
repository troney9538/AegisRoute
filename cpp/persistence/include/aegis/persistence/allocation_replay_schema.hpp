#pragma once

namespace aegis::persistence {

// Independent allocation replay database format.
inline constexpr int allocation_schema_version = 1001;
inline constexpr int allocation_application_id = 0x41474152;

inline constexpr char allocation_replay_schema[] = R"SQL(
CREATE TABLE consumed_native_allocations (
    circuit_id BLOB PRIMARY KEY NOT NULL
        CHECK (
            typeof(circuit_id) = 'blob'
            AND length(circuit_id) = 8
            AND circuit_id != zeroblob(8)
        )
) WITHOUT ROWID;
)SQL";

} // namespace aegis::persistence
