#pragma once

#include <sqlite3.h>

#include <cstdint>
#include <memory>
#include <optional>
#include <string_view>

namespace aegis::persistence {

inline constexpr char reporter_sequence_schema[] = R"SQL(
CREATE TABLE reporter_sequence (
    reporter TEXT NOT NULL,
    epoch TEXT NOT NULL,
    sequence INTEGER NOT NULL CHECK (typeof(sequence) = 'integer' AND sequence > 0),
    PRIMARY KEY (reporter, epoch)
) WITHOUT ROWID;
)SQL";

[[nodiscard]] inline std::optional<std::uint64_t> reserve_reporter_sequence(
    sqlite3* db, std::string_view reporter, std::string_view epoch)
{
    if (db == nullptr || reporter.empty() || reporter.size() > 128 ||
        epoch.empty() || epoch.size() > 128 || sqlite3_get_autocommit(db) == 0)
        return std::nullopt;

    constexpr char sql[] = R"SQL(
INSERT INTO reporter_sequence (reporter, epoch, sequence)
VALUES (?1, ?2, 1)
ON CONFLICT (reporter, epoch) DO UPDATE SET sequence = sequence + 1
WHERE sequence < 9223372036854775807
RETURNING sequence;
)SQL";

    sqlite3_stmt* raw = nullptr;
    const int prepared = sqlite3_prepare_v2(db, sql, -1, &raw, nullptr);
    const std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)>
        statement(raw, sqlite3_finalize);
    if (prepared != SQLITE_OK ||
        sqlite3_bind_text(raw, 1, reporter.data(),
                          static_cast<int>(reporter.size()), SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_text(raw, 2, epoch.data(),
                          static_cast<int>(epoch.size()), SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_step(raw) != SQLITE_ROW)
        return std::nullopt;

    const auto sequence = sqlite3_column_int64(raw, 0);
    // Step through completion so the implicit transaction commits.
    if (sequence <= 0 || sqlite3_step(raw) != SQLITE_DONE)
        return std::nullopt;

    return static_cast<std::uint64_t>(sequence);
}

} // namespace aegis::persistence
