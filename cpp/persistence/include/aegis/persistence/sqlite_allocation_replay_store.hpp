#pragma once

#include <aegis/persistence/replay_state_store.hpp>
#include <aegis/persistence/allocation_replay_schema.hpp>
#include <aegis/persistence/replay_sequence_codec.hpp>

#include <sqlite3.h>

#include <cstdint>

namespace aegis::persistence {

// Separate allocation replay database schema.
// Never apply this schema to an operational Controller DB.


// The caller owns a dedicated, validated SQLite connection.
// Connection access must be serialized.
//
// No session keys, private keys, plaintext traffic,
// or route details are persisted here.
class SqliteAllocationReplayStore final {
public:
    explicit SqliteAllocationReplayStore(
        sqlite3* db) noexcept
        : db_{db}
    {}

    SqliteAllocationReplayStore(
        const SqliteAllocationReplayStore&) = delete;

    SqliteAllocationReplayStore& operator=(
        const SqliteAllocationReplayStore&) = delete;

    [[nodiscard]] ReplayAcceptanceResult consume(
        std::uint64_t circuit_id)
    {
        using Result = ReplayAcceptanceResult;

        if (circuit_id == 0) {
            return Result::rejected;
        }

        if (db_ == nullptr || quarantined_) {
            return Result::storage_error;
        }

        if (!sqlite3_get_autocommit(db_)) {
            quarantined_ = true;
            return Result::storage_error;
        }

        if (!execute("BEGIN IMMEDIATE;")) {
            quarantined_ = true;
            return Result::storage_error;
        }

        const auto fail = [&]() {
            (void)execute("ROLLBACK;");
            quarantined_ = true;
            return Result::storage_error;
        };

        sqlite3_stmt* statement = nullptr;

        constexpr char sql[] =
            "INSERT INTO consumed_native_allocations "
            "(circuit_id) VALUES (?1) "
            "ON CONFLICT(circuit_id) DO NOTHING;";

        if (sqlite3_prepare_v2(
                db_, sql, -1, &statement, nullptr)
                != SQLITE_OK) {
            if (statement != nullptr) {
                sqlite3_finalize(statement);
            }
            return fail();
        }

        const auto bytes =
            encode_replay_sequence(circuit_id);

        if (sqlite3_bind_blob(
                statement, 1,
                bytes.data(),
                static_cast<int>(bytes.size()),
                SQLITE_TRANSIENT) != SQLITE_OK) {
            sqlite3_finalize(statement);
            return fail();
        }

        const int stepped = sqlite3_step(statement);
        const int changed = sqlite3_changes(db_);
        const int finalized =
            sqlite3_finalize(statement);

        if (stepped != SQLITE_DONE ||
            finalized != SQLITE_OK ||
            (changed != 0 && changed != 1)) {
            return fail();
        }

        if (!execute("COMMIT;") ||
            !sqlite3_get_autocommit(db_)) {
            return fail();
        }

        return changed == 1
            ? Result::accepted
            : Result::rejected;
    }

    [[nodiscard]] bool quarantined() const noexcept
    {
        return quarantined_;
    }

private:
    [[nodiscard]] bool execute(
        const char* sql) noexcept
    {
        return sqlite3_exec(
            db_, sql, nullptr, nullptr, nullptr)
            == SQLITE_OK;
    }

    sqlite3* db_{nullptr};
    bool quarantined_{false};
};

} // namespace aegis::persistence
