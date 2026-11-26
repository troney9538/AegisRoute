
#include <aegis/persistence/managed_sqlite_connection.hpp>
#include <aegis/persistence/replay_schema.hpp>
#include <aegis/persistence/replay_schema_v2.hpp>
#include <aegis/persistence/replay_schema_v3.hpp>
#include <aegis/persistence/sqlite_storage_policy_config.hpp>

#include <sqlite3.h>

#include <cstdlib>
#include <iostream>
#include <string>
#include <string_view>

using namespace aegis::persistence;

namespace {

bool execute(sqlite3* db, const std::string& sql)
{
    return sqlite3_exec(
        db, sql.c_str(), nullptr, nullptr, nullptr
    ) == SQLITE_OK;
}

int scalar(sqlite3* db, const char* sql)
{
    sqlite3_stmt* statement = nullptr;

    if (sqlite3_prepare_v2(
            db, sql, -1, &statement, nullptr
        ) != SQLITE_OK)
        return -1;

    int value = -1;

    if (sqlite3_step(statement) == SQLITE_ROW)
        value = sqlite3_column_int(statement, 0);

    if (sqlite3_finalize(statement) != SQLITE_OK)
        return -1;

    return value;
}

bool exact_v3_schema(sqlite3* db)
{
    if (db == nullptr)
        return false;

    if (scalar(db, "PRAGMA user_version;") != 3)
        return false;

    if (scalar(db,
        "SELECT COUNT(*) FROM pragma_foreign_key_check;") != 0)
        return false;

    sqlite3_stmt* integrity = nullptr;

    if (sqlite3_prepare_v2(
            db, "PRAGMA integrity_check;",
            -1, &integrity, nullptr) != SQLITE_OK)
        return false;

    const bool integrity_ok =
        sqlite3_step(integrity) == SQLITE_ROW &&
        sqlite3_column_text(integrity, 0) != nullptr &&
        std::string(
            reinterpret_cast<const char*>(
                sqlite3_column_text(integrity, 0))) == "ok" &&
        sqlite3_step(integrity) == SQLITE_DONE;

    const int integrity_final = sqlite3_finalize(integrity);

    if (!integrity_ok || integrity_final != SQLITE_OK)
        return false;

    sqlite3* reference = nullptr;

    if (sqlite3_open_v2(
            ":memory:", &reference,
            SQLITE_OPEN_READWRITE |
            SQLITE_OPEN_CREATE |
            SQLITE_OPEN_MEMORY,
            nullptr) != SQLITE_OK) {
        if (reference != nullptr)
            sqlite3_close(reference);
        return false;
    }

    const bool built =
        execute(reference, std::string(replay_schema_v1)) &&
        execute(reference, std::string(replay_schema_v2_migration)) &&
        execute(reference, std::string(replay_schema_v3_migration));

    if (!built) {
        sqlite3_close(reference);
        return false;
    }

    constexpr const char* query =
        "SELECT type, name, sql FROM sqlite_master "
        "WHERE name NOT LIKE 'sqlite_%' "
        "ORDER BY type, name;";

    sqlite3_stmt* actual = nullptr;
    sqlite3_stmt* canonical = nullptr;

    const bool prepared =
        sqlite3_prepare_v2(
            db, query, -1, &actual, nullptr) == SQLITE_OK &&
        sqlite3_prepare_v2(
            reference, query, -1,
            &canonical, nullptr) == SQLITE_OK;

    bool valid = prepared;
    int objects = 0;

    if (prepared) {
        while (true) {
            const int a = sqlite3_step(actual);
            const int b = sqlite3_step(canonical);

            if (a == SQLITE_DONE && b == SQLITE_DONE)
                break;

            if (a != SQLITE_ROW || b != SQLITE_ROW) {
                valid = false;
                break;
            }

            ++objects;

            for (int column = 0; column < 3; ++column) {
                const auto* left =
                    sqlite3_column_text(actual, column);
                const auto* right =
                    sqlite3_column_text(canonical, column);

                if (left == nullptr || right == nullptr ||
                    std::string_view(
                        reinterpret_cast<const char*>(left)) !=
                    std::string_view(
                        reinterpret_cast<const char*>(right))) {
                    valid = false;
                    break;
                }
            }

            if (!valid)
                break;
        }
    }

    const int actual_finalize =
        actual == nullptr ? SQLITE_OK : sqlite3_finalize(actual);

    const int canonical_finalize =
        canonical == nullptr ? SQLITE_OK : sqlite3_finalize(canonical);

    const bool finalized =
        actual_finalize == SQLITE_OK &&
        canonical_finalize == SQLITE_OK;

    const bool closed = sqlite3_close(reference) == SQLITE_OK;

    return valid && objects == 23 && finalized && closed;
}


} // namespace

int main(int argc, char** argv)
{
    if (argc != 5 ||
        std::string_view(argv[1]) != "--config" ||
        std::string_view(argv[3]) != "--migrate") {
        std::cerr
            << "Usage: aegis-db-migrate-v2-v3 "
            << "--config /absolute/path/storage-policy.conf "
            << "--migrate /absolute/path/replay.db\n";
        return EXIT_FAILURE;
    }

    SqliteStoragePolicy policy{};

    if (load_storage_policy_config(
            argv[2], policy
        ) != StoragePolicyConfigResult::success) {
        std::cerr
            << "Migration refused: invalid trusted "
            << "storage-policy configuration\n";
        return EXIT_FAILURE;
    }

    const std::string database_path(argv[4]);

    ManagedSqliteConnection connection;

    if (connection.initialize(
            database_path,
            SqliteOpenPolicy::existing_only,
            policy,
            2
        ) != SqliteInitializationResult::success) {
        std::cerr
            << "Migration refused: source is not "
            << "a validated V2 database\n";
        return EXIT_FAILURE;
    }

    sqlite3* db = connection.get();

    if (db == nullptr ||
        !execute(db, "BEGIN IMMEDIATE;")) {
        std::cerr
            << "Migration refused: transaction unavailable\n";
        return EXIT_FAILURE;
    }

    const bool applied =
        execute(db, std::string(replay_schema_v3_migration)) &&
        execute(db, "PRAGMA user_version=3;") &&
        exact_v3_schema(db);

    if (!applied) {
        const bool rolled_back =
            execute(db, "ROLLBACK;");

        std::cerr
            << "Migration failed: pre-commit validation; "
            << "rollback "
            << (rolled_back ? "succeeded" : "failed")
            << '\n';

        return EXIT_FAILURE;
    }

    if (!execute(db, "COMMIT;")) {
        const bool rolled_back =
            execute(db, "ROLLBACK;");

        std::cerr
            << "Migration failed: commit error; "
            << "rollback "
            << (rolled_back ? "attempted successfully"
                            : "failed or unavailable")
            << '\n';

        return EXIT_FAILURE;
    }

    connection.close();

    // A V2-validated connection must never be reused
    // as proof that the migrated database is valid V3.
    ManagedSqliteConnection verified;

    if (verified.initialize(
            database_path,
            SqliteOpenPolicy::existing_only,
            policy,
            3
        ) != SqliteInitializationResult::success) {
        std::cerr
            << "Migration committed, but independent "
            << "V3 validation failed. Do not use "
            << "this database until investigated.\n";
        return EXIT_FAILURE;
    }

    sqlite3* final_db = verified.get();

    if (final_db == nullptr ||
        !exact_v3_schema(final_db)) {
        std::cerr
            << "Migration committed, but final "
            << "security validation failed\n";
        return EXIT_FAILURE;
    }

    verified.close();

    std::cout
        << "PASS: Explicit V2-to-V3 migration "
        << "and independent validation\n";

    return EXIT_SUCCESS;
}
