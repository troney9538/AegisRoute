#include <aegis/persistence/sqlite_replay_state_store.hpp>
#include <aegis/persistence/replay_sequence_codec.hpp>

#include <sqlite3.h>

#include <cstdint>
#include <limits>
#include <span>
#include <string_view>

namespace aegis::persistence {

namespace {

bool execute_sql(sqlite3* database, const char* sql) noexcept
{
    return sqlite3_exec(
        database, sql, nullptr, nullptr, nullptr
    ) == SQLITE_OK;
}

class Statement final {
public:
    Statement(sqlite3* database, const char* sql) noexcept
    {
        if (sqlite3_prepare_v2(
                database, sql, -1, &statement_, nullptr
            ) != SQLITE_OK) {
            statement_ = nullptr;
        }
    }

    ~Statement()
    {
        if (statement_ != nullptr) {
            sqlite3_finalize(statement_);
        }
    }

    Statement(const Statement&) = delete;
    Statement& operator=(const Statement&) = delete;

    sqlite3_stmt* get() const noexcept
    {
        return statement_;
    }

private:
    sqlite3_stmt* statement_ = nullptr;
};

bool bind_text(
    sqlite3_stmt* statement,
    int index,
    std::string_view value
) noexcept
{
    if (value.empty() ||
        value.size() >
            static_cast<std::size_t>(
                std::numeric_limits<int>::max()
            )) {
        return false;
    }

    return sqlite3_bind_text(
        statement,
        index,
        value.data(),
        static_cast<int>(value.size()),
        SQLITE_TRANSIENT
    ) == SQLITE_OK;
}

bool bind_sequence(
    sqlite3_stmt* statement,
    int index,
    std::uint64_t sequence
) noexcept
{
    const auto encoded = encode_replay_sequence(sequence);

    return sqlite3_bind_blob(
        statement,
        index,
        encoded.data(),
        static_cast<int>(encoded.size()),
        SQLITE_TRANSIENT
    ) == SQLITE_OK;
}

} // namespace

SqliteReplayStateStore::SqliteReplayStateStore(
    sqlite3* database
) noexcept
    : database_(database)
{
}

ReplayAcceptanceResult SqliteReplayStateStore::accept(
    std::string_view reporter_id,
    std::string_view reporting_epoch,
    std::uint64_t sequence_number
)
{
    if (database_ == nullptr ||
        connection_quarantined_) {
        return ReplayAcceptanceResult::storage_error;
    }

    // Security identifiers must not contain embedded NUL
    // bytes, which could be interpreted inconsistently
    // by other components using C-style strings.
    if (reporter_id.empty() ||
        reporting_epoch.empty() ||
        reporter_id.find('\0') != std::string_view::npos ||
        reporting_epoch.find('\0') != std::string_view::npos ||
        sequence_number == 0) {
        return ReplayAcceptanceResult::rejected;
    }

    // The caller must exclusively manage this connection.
    // Never enter an already active transaction.
    if (sqlite3_get_autocommit(database_) == 0) {
        connection_quarantined_ = true;
        return ReplayAcceptanceResult::storage_error;
    }

    if (!execute_sql(database_, "BEGIN IMMEDIATE;")) {
        if (sqlite3_get_autocommit(database_) == 0) {
            connection_quarantined_ = true;
        }
        return ReplayAcceptanceResult::storage_error;
    }

    const auto rollback = [&]() noexcept {
        const bool rollback_ok =
            execute_sql(database_, "ROLLBACK;");

        const bool idle =
            sqlite3_get_autocommit(database_) != 0;

        if (!rollback_ok || !idle) {
            connection_quarantined_ = true;
            return false;
        }

        return true;
    };

    // All prepared statements must be destroyed before
    // rollback or commit is attempted.
    ReplayAcceptanceResult result =
        ReplayAcceptanceResult::storage_error;

    bool query_succeeded = false;

    {
        Statement query(
            database_,
            "SELECT highest_sequence "
            "FROM health_report_replay_state "
            "WHERE reporter_id = ? AND reporting_epoch = ?;"
        );

        if (query.get() != nullptr &&
            bind_text(query.get(), 1, reporter_id) &&
            bind_text(query.get(), 2, reporting_epoch)) {

            const int step_result = sqlite3_step(query.get());

            if (step_result == SQLITE_DONE) {
                query_succeeded = true;
            } else if (step_result == SQLITE_ROW &&
                       sqlite3_column_type(query.get(), 0) ==
                           SQLITE_BLOB &&
                       sqlite3_column_bytes(query.get(), 0) == 8) {

                const auto* data =
                    static_cast<const std::uint8_t*>(
                        sqlite3_column_blob(query.get(), 0)
                    );

                std::uint64_t highest = 0;

                if (data != nullptr &&
                    decode_replay_sequence(
                        std::span<const std::uint8_t>(data, 8),
                        highest
                    )) {
                    query_succeeded = true;

                    if (sequence_number <= highest) {
                        result = ReplayAcceptanceResult::rejected;
                    }
                }
            }
        }
    }

    // The query statement has now been finalized.
    if (!query_succeeded) {
        (void)rollback();
        return ReplayAcceptanceResult::storage_error;
    }

    if (result == ReplayAcceptanceResult::rejected) {
        return rollback()
            ? ReplayAcceptanceResult::rejected
            : ReplayAcceptanceResult::storage_error;
    }

    bool update_succeeded = false;

    {
        Statement update(
            database_,
            "INSERT INTO health_report_replay_state "
            "(reporter_id, reporting_epoch, highest_sequence) "
            "VALUES (?, ?, ?) "
            "ON CONFLICT(reporter_id, reporting_epoch) "
            "DO UPDATE SET highest_sequence = excluded.highest_sequence;"
        );

        if (update.get() != nullptr &&
            bind_text(update.get(), 1, reporter_id) &&
            bind_text(update.get(), 2, reporting_epoch) &&
            bind_sequence(update.get(), 3, sequence_number) &&
            sqlite3_step(update.get()) == SQLITE_DONE) {
            update_succeeded = true;
        }
    }

    // The update statement has now been finalized.
    if (!update_succeeded) {
        (void)rollback();
        return ReplayAcceptanceResult::storage_error;
    }

    if (!execute_sql(database_, "COMMIT;")) {
        (void)rollback();
        return ReplayAcceptanceResult::storage_error;
    }

    if (sqlite3_get_autocommit(database_) == 0) {
        connection_quarantined_ = true;
        return ReplayAcceptanceResult::storage_error;
    }

    return ReplayAcceptanceResult::accepted;
}

} // namespace aegis::persistence
