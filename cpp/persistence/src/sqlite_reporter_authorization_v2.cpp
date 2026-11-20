#include <aegis/persistence/sqlite_reporter_authorization_v2.hpp>

#include <sqlite3.h>

#include <cstdint>
#include <limits>
#include <string_view>

namespace aegis::persistence {
namespace {

bool valid_id(std::string_view value) noexcept
{
    return !value.empty() &&
        value.find('\0') == std::string_view::npos &&
        value.size() <= static_cast<std::size_t>(
            std::numeric_limits<int>::max());
}

bool sql(sqlite3* db, const char* command) noexcept
{
    return sqlite3_exec(
        db, command, nullptr, nullptr, nullptr) == SQLITE_OK;
}

class Statement final {
public:
    Statement(sqlite3* db, const char* query) noexcept
    {
        if (sqlite3_prepare_v2(
                db, query, -1, &stmt_, nullptr) != SQLITE_OK) {
            stmt_ = nullptr;
        }
    }

    ~Statement()
    {
        if (stmt_) (void)sqlite3_finalize(stmt_);
    }

    Statement(const Statement&) = delete;
    Statement& operator=(const Statement&) = delete;

    sqlite3_stmt* get() const noexcept { return stmt_; }

private:
    sqlite3_stmt* stmt_ = nullptr;
};

} // namespace

AuthorizationResult
SqliteReporterAuthorizationV2::execute_change(
    const char* command,
    std::string_view reporter,
    std::string_view value,
    std::int64_t timestamp,
    bool uses_timestamp)
{
    using R = AuthorizationResult;

    if (!db_ || quarantined_) return R::storage_error;

    if (!valid_id(reporter) || !valid_id(value) ||
        (uses_timestamp && timestamp <= 0)) {
        return R::rejected;
    }

    if (sqlite3_get_autocommit(db_) == 0) {
        quarantined_ = true;
        return R::storage_error;
    }

    if (!sql(db_, "BEGIN IMMEDIATE;")) {
        // An unexpected transaction-start failure makes this
        // manager unusable until a new validated connection
        // and manager are established.
        quarantined_ = true;
        return R::storage_error;
    }

    const auto rollback = [&]() noexcept {
        const bool ok = sql(db_, "ROLLBACK;");
        const bool idle = sqlite3_get_autocommit(db_) != 0;
        if (!ok || !idle) quarantined_ = true;
        return ok && idle;
    };

    bool succeeded = false;
    bool conflict = false;

    {
        Statement stmt(db_, command);

        if (stmt.get() &&
            sqlite3_bind_text(
                stmt.get(), 1, reporter.data(),
                static_cast<int>(reporter.size()),
                SQLITE_TRANSIENT) == SQLITE_OK &&
            sqlite3_bind_text(
                stmt.get(), 2, value.data(),
                static_cast<int>(value.size()),
                SQLITE_TRANSIENT) == SQLITE_OK &&
            (!uses_timestamp ||
             sqlite3_bind_int64(
                stmt.get(), 3, timestamp) == SQLITE_OK)) {

            const int rc = sqlite3_step(stmt.get());

            if (rc == SQLITE_DONE) {
                succeeded = sqlite3_changes(db_) == 1;
                conflict = !succeeded;
            } else {
                // Only uniqueness conflicts are expected
                // business rejections. CHECK, trigger, foreign-key,
                // and other constraint failures indicate a storage
                // or security-state problem.
                const int extended = sqlite3_extended_errcode(db_);

                conflict =
                    extended == SQLITE_CONSTRAINT_PRIMARYKEY ||
                    extended == SQLITE_CONSTRAINT_UNIQUE;
            }
        }
    }

    if (!succeeded) {
        const bool ok = rollback();

        if (!ok || !conflict) {
            quarantined_ = true;
            return R::storage_error;
        }

        return R::rejected;
    }

    if (!sql(db_, "COMMIT;")) {
        quarantined_ = true;
        (void)rollback();
        return R::storage_error;
    }

    if (sqlite3_get_autocommit(db_) == 0) {
        quarantined_ = true;
        return R::storage_error;
    }

    return R::applied;
}

AuthorizationResult
SqliteReporterAuthorizationV2::authorize(
    std::string_view reporter,
    std::string_view relay)
{
    return execute_change(
        "INSERT INTO health_report_relay_authorization "
        "(reporter_id, relay_id) VALUES (?1, ?2);",
        reporter, relay, 0, false);
}

AuthorizationResult
SqliteReporterAuthorizationV2::revoke_authorization(
    std::string_view reporter,
    std::string_view relay)
{
    return execute_change(
        "DELETE FROM health_report_relay_authorization "
        "WHERE reporter_id=?1 AND relay_id=?2;",
        reporter, relay, 0, false);
}

AuthorizationResult
SqliteReporterAuthorizationV2::issue_epoch(
    std::string_view reporter,
    std::string_view epoch,
    std::int64_t issued_at_ms)
{
    return execute_change(
        "INSERT INTO health_report_epoch_history "
        "(reporter_id, reporting_epoch, issued_at_unix_ms, "
        "revoked_at_unix_ms) VALUES (?1, ?2, ?3, NULL);",
        reporter, epoch, issued_at_ms, true);
}

AuthorizationResult
SqliteReporterAuthorizationV2::revoke_epoch(
    std::string_view reporter,
    std::string_view epoch,
    std::int64_t revoked_at_ms)
{
    return execute_change(
        "UPDATE health_report_epoch_history "
        "SET revoked_at_unix_ms=?3 "
        "WHERE reporter_id=?1 AND reporting_epoch=?2 "
        "AND revoked_at_unix_ms IS NULL "
        "AND issued_at_unix_ms<=?3;",
        reporter, epoch, revoked_at_ms, true);
}

} // namespace aegis::persistence
