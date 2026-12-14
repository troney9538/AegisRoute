#include <aegis/persistence/replay_schema_v2.hpp>
#include <aegis/persistence/allocation_replay_schema.hpp>
#include <aegis/persistence/replay_schema_v3.hpp>
#include <aegis/persistence/managed_sqlite_connection.hpp>
#include <aegis/persistence/sqlite_file_validation.hpp>
#include <aegis/persistence/sqlite_open_flags.hpp>
#include <aegis/persistence/sqlite_parent_validation.hpp>
#include <aegis/persistence/sqlite_path_validation.hpp>
#include <aegis/persistence/replay_schema.hpp>

#include <sqlite3.h>

#include <unistd.h>
#include <sys/stat.h>

#include <filesystem>
#include <string>
#include <string_view>

namespace aegis::persistence {

ManagedSqliteConnection::~ManagedSqliteConnection() noexcept
{
    // Invalidate access before releasing the owned handle.
    validated_ = false;

    if (database_ == nullptr) {
        return;
    }

    // sqlite3_close_v2() permits deferred cleanup when SQLite
    // statements or other dependent objects remain outstanding.
    //
    // This does not make borrowed handles safe to use after
    // the manager's lifetime ends.
    (void)sqlite3_close_v2(database_);
    database_ = nullptr;
}

bool ManagedSqliteConnection::open(
    std::string_view database_path,
    SqliteOpenPolicy policy,
    const SqliteStoragePolicy& storage_policy
)
{
    // Do not replace an existing connection.
    if (database_ != nullptr) {
        return false;
    }

    validated_ = false;

    // Provisioning is intentionally unavailable here.
    if (policy != SqliteOpenPolicy::existing_only) {
        return false;
    }

    if (!is_valid_sqlite_database_path(database_path)) {
        return false;
    }

    // The declared database owner must match the service
    // identity running this process.
    if (storage_policy.database_owner != ::geteuid()) {
        return false;
    }

    const std::filesystem::path path(database_path);

    const auto parent_result = validate_sqlite_parents(
        path,
        storage_policy.database_owner,
        storage_policy.trusted_administrator,
        storage_policy.approved_administrative_paths
    );

    if (parent_result != SqliteParentValidationResult::valid) {
        return false;
    }

    const auto file_result = validate_sqlite_file(
        path,
        storage_policy.database_owner
    );

    if (file_result != SqliteFileValidationResult::valid) {
        return false;
    }

    const int flags = sqlite_open_flags(policy);

    if (flags == 0) {
        return false;
    }

    // sqlite3_open_v2() requires a null-terminated filename.
    const std::string filename(database_path);

    sqlite3* candidate = nullptr;

    const int result = sqlite3_open_v2(
        filename.c_str(),
        &candidate,
        flags,
        nullptr
    );

    if (result != SQLITE_OK || candidate == nullptr) {
        if (candidate != nullptr) {
            (void)sqlite3_close_v2(candidate);
        }

        return false;
    }

    // Opening a database is not equivalent to validating its
    // schema, integrity, persistent storage, or replay state.
    //
    // Retain ownership, but do not expose the handle through
    // get() until those checks are implemented.
    database_ = candidate;

    return true;
}

namespace {

bool execute_sql(sqlite3* db, const char* sql)
{
    return sqlite3_exec(
        db, sql, nullptr, nullptr, nullptr
    ) == SQLITE_OK;
}

bool verify_integer_pragma(
    sqlite3* db,
    const char* sql,
    int expected
)
{
    sqlite3_stmt* statement = nullptr;

    if (sqlite3_prepare_v2(
            db, sql, -1, &statement, nullptr
        ) != SQLITE_OK) {
        return false;
    }

    const bool valid =
        sqlite3_step(statement) == SQLITE_ROW &&
        sqlite3_column_int(statement, 0) == expected;

    sqlite3_finalize(statement);
    return valid;
}

bool verify_text_pragma(
    sqlite3* db,
    const char* sql,
    const char* expected
)
{
    sqlite3_stmt* statement = nullptr;

    if (sqlite3_prepare_v2(
            db, sql, -1, &statement, nullptr
        ) != SQLITE_OK) {
        return false;
    }

    bool valid = false;

    if (sqlite3_step(statement) == SQLITE_ROW) {
        const auto* value =
            sqlite3_column_text(statement, 0);

        if (value != nullptr) {
            valid =
                std::string(
                    reinterpret_cast<const char*>(value)
                ) == expected;
        }
    }

    sqlite3_finalize(statement);
    return valid;
}

bool verify_integrity(sqlite3* db)
{
    return verify_text_pragma(
        db, "PRAGMA integrity_check;", "ok"
    );
}

bool verify_schema(sqlite3* db)
{
    if (!verify_integer_pragma(
            db, "PRAGMA user_version;", 1
        )) {
        return false;
    }

    sqlite3_stmt* statement = nullptr;

    constexpr const char* sql =
        "SELECT type, name, sql "
        "FROM sqlite_master "
        "WHERE name NOT LIKE 'sqlite_%' "
        "ORDER BY type, name;";

    if (sqlite3_prepare_v2(
            db, sql, -1, &statement, nullptr
        ) != SQLITE_OK) {
        return false;
    }

    bool valid = false;

    if (sqlite3_step(statement) == SQLITE_ROW) {
        const auto* type =
            sqlite3_column_text(statement, 0);

        const auto* name =
            sqlite3_column_text(statement, 1);

        const auto* definition =
            sqlite3_column_text(statement, 2);

        if (type != nullptr &&
            name != nullptr &&
            definition != nullptr) {

            const std::string object_type(
                reinterpret_cast<const char*>(type)
            );

            const std::string object_name(
                reinterpret_cast<const char*>(name)
            );

            const std::string schema(
                reinterpret_cast<const char*>(definition)
            );

            valid =
                object_type == "table" &&
                object_name ==
                    "health_report_replay_state" &&
                schema.find(
                    "PRIMARY KEY (reporter_id, reporting_epoch)"
                ) != std::string::npos &&
                schema.find(
                    "typeof(highest_sequence) = 'blob'"
                ) != std::string::npos &&
                schema.find(
                    "length(highest_sequence) = 8"
                ) != std::string::npos &&
                schema.find(
                    "CHECK (length(reporter_id) > 0)"
                ) != std::string::npos &&
                schema.find(
                    "CHECK (length(reporting_epoch) > 0)"
                ) != std::string::npos &&
                schema.find("WITHOUT ROWID") !=
                    std::string::npos;
        }
    }

    if (valid) {
        valid = sqlite3_step(statement) == SQLITE_DONE;
    }

    sqlite3_finalize(statement);

    return valid;
}


bool verify_schema_v2(sqlite3* db)
{
    if (db == nullptr ||
        !verify_integer_pragma(
            db, "PRAGMA user_version;", 2)) {
        return false;
    }

    sqlite3* reference = nullptr;

    if (sqlite3_open_v2(
            ":memory:",
            &reference,
            SQLITE_OPEN_READWRITE |
                SQLITE_OPEN_CREATE |
                SQLITE_OPEN_MEMORY,
            nullptr) != SQLITE_OK) {
        if (reference != nullptr)
            sqlite3_close(reference);
        return false;
    }

    const auto close_reference = [&]() {
        return sqlite3_close(reference) == SQLITE_OK;
    };

    // Build the expected V2 schema from the same canonical
    // V1 definition used by the database provisioner.
    // Retain exact sqlite_master comparison below.
    const std::string v1(replay_schema_v1);

    const std::string v2(replay_schema_v2_migration);

    if (sqlite3_exec(
            reference, v1.c_str(),
            nullptr, nullptr, nullptr) != SQLITE_OK ||
        sqlite3_exec(
            reference, v2.c_str(),
            nullptr, nullptr, nullptr) != SQLITE_OK) {
        (void)close_reference();
        return false;
    }

    constexpr const char* query =
        "SELECT type, name, sql "
        "FROM sqlite_master "
        "WHERE name NOT LIKE 'sqlite_%' "
        "ORDER BY type, name;";

    sqlite3_stmt* actual = nullptr;
    sqlite3_stmt* expected = nullptr;

    if (sqlite3_prepare_v2(
            db, query, -1, &actual, nullptr) != SQLITE_OK ||
        sqlite3_prepare_v2(
            reference, query, -1,
            &expected, nullptr) != SQLITE_OK) {
        if (actual != nullptr)
            sqlite3_finalize(actual);
        if (expected != nullptr)
            sqlite3_finalize(expected);
        (void)close_reference();
        return false;
    }

    bool valid = true;
    int objects = 0;

    while (true) {
        const int actual_rc = sqlite3_step(actual);
        const int expected_rc = sqlite3_step(expected);

        if (actual_rc == SQLITE_DONE &&
            expected_rc == SQLITE_DONE) {
            break;
        }

        if (actual_rc != SQLITE_ROW ||
            expected_rc != SQLITE_ROW) {
            valid = false;
            break;
        }

        ++objects;

        for (int column = 0; column < 3; ++column) {
            const auto* a =
                sqlite3_column_text(actual, column);
            const auto* e =
                sqlite3_column_text(expected, column);

            if (a == nullptr || e == nullptr ||
                std::string_view(
                    reinterpret_cast<const char*>(a)) !=
                std::string_view(
                    reinterpret_cast<const char*>(e))) {
                valid = false;
                break;
            }
        }

        if (!valid)
            break;
    }

    const int actual_final = sqlite3_finalize(actual);
    const int expected_final = sqlite3_finalize(expected);
    const bool closed = close_reference();

    return valid &&
        objects == 4 &&
        actual_final == SQLITE_OK &&
        expected_final == SQLITE_OK &&
        closed;
}

bool verify_schema_v3(sqlite3* db)
{
    if (db == nullptr ||
        !verify_integer_pragma(
            db, "PRAGMA user_version;", 3)) {
        return false;
    }

    sqlite3* reference = nullptr;

    if (sqlite3_open_v2(
            ":memory:",
            &reference,
            SQLITE_OPEN_READWRITE |
                SQLITE_OPEN_CREATE |
                SQLITE_OPEN_MEMORY,
            nullptr) != SQLITE_OK) {
        if (reference != nullptr)
            sqlite3_close(reference);
        return false;
    }

    const auto close_reference = [&]() {
        return sqlite3_close(reference) == SQLITE_OK;
    };

    // Build the expected V3 schema from canonical V1,
    // V2, and V3 definitions.
    // Retain exact sqlite_master comparison below.
    const std::string v1(replay_schema_v1);

    const std::string v2(replay_schema_v2_migration);
    const std::string v3(replay_schema_v3_migration);

    if (sqlite3_exec(
            reference, v1.c_str(),
            nullptr, nullptr, nullptr) != SQLITE_OK ||
        sqlite3_exec(
            reference, v2.c_str(),
            nullptr, nullptr, nullptr) != SQLITE_OK ||
        sqlite3_exec(
            reference, v3.c_str(),
            nullptr, nullptr, nullptr) != SQLITE_OK) {
        (void)close_reference();
        return false;
    }

    constexpr const char* query =
        "SELECT type, name, sql "
        "FROM sqlite_master "
        "WHERE name NOT LIKE 'sqlite_%' "
        "ORDER BY type, name;";

    sqlite3_stmt* actual = nullptr;
    sqlite3_stmt* expected = nullptr;

    if (sqlite3_prepare_v2(
            db, query, -1, &actual, nullptr) != SQLITE_OK ||
        sqlite3_prepare_v2(
            reference, query, -1,
            &expected, nullptr) != SQLITE_OK) {
        if (actual != nullptr)
            sqlite3_finalize(actual);
        if (expected != nullptr)
            sqlite3_finalize(expected);
        (void)close_reference();
        return false;
    }

    bool valid = true;
    int objects = 0;

    while (true) {
        const int actual_rc = sqlite3_step(actual);
        const int expected_rc = sqlite3_step(expected);

        if (actual_rc == SQLITE_DONE &&
            expected_rc == SQLITE_DONE) {
            break;
        }

        if (actual_rc != SQLITE_ROW ||
            expected_rc != SQLITE_ROW) {
            valid = false;
            break;
        }

        ++objects;

        for (int column = 0; column < 3; ++column) {
            const auto* a =
                sqlite3_column_text(actual, column);
            const auto* e =
                sqlite3_column_text(expected, column);

            if (a == nullptr || e == nullptr ||
                std::string_view(
                    reinterpret_cast<const char*>(a)) !=
                std::string_view(
                    reinterpret_cast<const char*>(e))) {
                valid = false;
                break;
            }
        }

        if (!valid)
            break;
    }

    const int actual_final = sqlite3_finalize(actual);
    const int expected_final = sqlite3_finalize(expected);
    const bool closed = close_reference();

    return valid &&
        objects == 23 &&
        actual_final == SQLITE_OK &&
        expected_final == SQLITE_OK &&
        closed;
}



bool verify_allocation_schema(sqlite3* db)
{
    if (!verify_integer_pragma(
            db, "PRAGMA user_version;",
            allocation_schema_version) ||
        !verify_integer_pragma(
            db, "PRAGMA application_id;",
            allocation_application_id)) {
        return false;
    }

    sqlite3* reference = nullptr;

    if (sqlite3_open(":memory:", &reference) != SQLITE_OK) {
        if (reference != nullptr)
            sqlite3_close(reference);
        return false;
    }

    if (!execute_sql(reference, allocation_replay_schema)) {
        sqlite3_close(reference);
        return false;
    }

    constexpr char query[] =
        "SELECT type,name,tbl_name,sql "
        "FROM sqlite_schema ORDER BY type,name;";

    sqlite3_stmt* actual = nullptr;
    sqlite3_stmt* expected = nullptr;

    bool valid =
        sqlite3_prepare_v2(
            db, query, -1, &actual, nullptr) == SQLITE_OK &&
        sqlite3_prepare_v2(
            reference, query, -1,
            &expected, nullptr) == SQLITE_OK;

    int objects = 0;

    while (valid) {
        const int a = sqlite3_step(actual);
        const int e = sqlite3_step(expected);

        if (a == SQLITE_DONE && e == SQLITE_DONE)
            break;

        if (a != SQLITE_ROW || e != SQLITE_ROW) {
            valid = false;
            break;
        }

        ++objects;

        for (int column = 0; column < 4; ++column) {
            const auto* av =
                sqlite3_column_text(actual, column);
            const auto* ev =
                sqlite3_column_text(expected, column);

            if (av == nullptr || ev == nullptr ||
                std::string_view(
                    reinterpret_cast<const char*>(av)) !=
                std::string_view(
                    reinterpret_cast<const char*>(ev))) {
                valid = false;
                break;
            }
        }
    }

    const int af = sqlite3_finalize(actual);
    const int ef = sqlite3_finalize(expected);
    const int closed = sqlite3_close(reference);

    if (!valid || objects != 1 ||
        af != SQLITE_OK || ef != SQLITE_OK ||
        closed != SQLITE_OK) {
        return false;
    }

    return verify_integer_pragma(
        db,
        "SELECT EXISTS("
        "SELECT 1 FROM consumed_native_allocations "
        "WHERE typeof(circuit_id) != 'blob' "
        "OR length(circuit_id) != 8 "
        "OR circuit_id = zeroblob(8));",
        0);
}

} // namespace

SqliteInitializationResult ManagedSqliteConnection::initialize(
    std::string_view database_path,
    SqliteOpenPolicy policy,
    const SqliteStoragePolicy& storage_policy
)
{
    return initialize(
        database_path, policy, storage_policy, 1);
}

SqliteInitializationResult ManagedSqliteConnection::initialize(
    std::string_view database_path,
    SqliteOpenPolicy policy,
    const SqliteStoragePolicy& storage_policy,
    int expected_schema_version
)
{
    if (expected_schema_version != 1 &&
        expected_schema_version != 2 &&
        expected_schema_version != 3 &&
        expected_schema_version != allocation_schema_version) {
        return SqliteInitializationResult::schema_invalid;
    }

    if (database_ != nullptr) {
        return SqliteInitializationResult::invalid_lifecycle;
    }

    if (!is_valid_sqlite_database_path(database_path)) {
        return SqliteInitializationResult::invalid_path;
    }

    if (policy != SqliteOpenPolicy::existing_only) {
        return SqliteInitializationResult::invalid_lifecycle;
    }

    const auto file_result = validate_sqlite_file(
        std::filesystem::path(database_path),
        storage_policy.database_owner
    );

    if (file_result == SqliteFileValidationResult::missing) {
        return SqliteInitializationResult::database_missing;
    }

    if (file_result != SqliteFileValidationResult::valid) {
        return SqliteInitializationResult::invalid_path;
    }

    if (expected_schema_version == allocation_schema_version) {
        struct stat info {};
        const std::string filename(database_path);

        if (::lstat(filename.c_str(), &info) != 0 ||
            !S_ISREG(info.st_mode) ||
            info.st_nlink != 1 ||
            (info.st_mode & 0777) != 0600) {
            return SqliteInitializationResult::invalid_path;
        }
    }

    if (!open(database_path, policy, storage_policy)) {
        return SqliteInitializationResult::open_failed;
    }

    const auto fail = [&](SqliteInitializationResult result) {
        close();
        return result;
    };

    if (!execute_sql(database_, "PRAGMA journal_mode=WAL;") ||
        !execute_sql(database_, "PRAGMA synchronous=FULL;") ||
        !execute_sql(database_, "PRAGMA foreign_keys=ON;") ||
        !execute_sql(database_, "PRAGMA busy_timeout=5000;")) {
        return fail(
            SqliteInitializationResult::configuration_failed
        );
    }

    if (!verify_text_pragma(
            database_, "PRAGMA journal_mode;", "wal"
        ) ||
        !verify_integer_pragma(
            database_, "PRAGMA synchronous;", 2
        ) ||
        !verify_integer_pragma(
            database_, "PRAGMA foreign_keys;", 1
        ) ||
        !verify_integer_pragma(
            database_, "PRAGMA busy_timeout;", 5000
        )) {
        return fail(
            SqliteInitializationResult::configuration_failed
        );
    }

    if (!verify_integrity(database_)) {
        return fail(
            SqliteInitializationResult::integrity_failed
        );
    }

    const bool schema_valid =
        expected_schema_version == 1
            ? verify_schema(database_)
            : expected_schema_version == 2
                ? verify_schema_v2(database_)
                : expected_schema_version == 3
                    ? verify_schema_v3(database_)
                    : verify_allocation_schema(database_);

    if (!schema_valid) {
        return fail(
            SqliteInitializationResult::schema_invalid
        );
    }

    validated_ = true;
    return SqliteInitializationResult::success;
}

sqlite3* ManagedSqliteConnection::get() const noexcept
{
    if (!validated_) {
        return nullptr;
    }

    return database_;
}

void ManagedSqliteConnection::close() noexcept
{
    validated_ = false;

    if (database_ == nullptr) {
        return;
    }

    // sqlite3_close() returns SQLITE_BUSY if statements,
    // backups, or other dependent objects remain active.
    //
    // Preserve ownership if closing fails. The handle must
    // never be silently discarded while it may remain live.
    if (sqlite3_close(database_) == SQLITE_OK) {
        database_ = nullptr;
    }
}

} // namespace aegis::persistence
