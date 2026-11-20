
#include <aegis/persistence/managed_sqlite_connection.hpp>
#include <aegis/persistence/replay_schema_v2.hpp>
#include <aegis/persistence/sqlite_open_policy.hpp>
#include <aegis/persistence/sqlite_storage_policy_config.hpp>

#include <sqlite3.h>
#include <unistd.h>

#include <cstdlib>
#include <iostream>
#include <string>

namespace {

bool execute(sqlite3* db, const char* sql)
{
    return sqlite3_exec(
        db, sql, nullptr, nullptr, nullptr
    ) == SQLITE_OK;
}

bool scalar_equals(
    sqlite3* db,
    const char* sql,
    const std::string& expected)
{
    sqlite3_stmt* statement = nullptr;

    if (sqlite3_prepare_v2(
            db, sql, -1, &statement, nullptr
        ) != SQLITE_OK) {
        return false;
    }

    bool matches = false;

    if (sqlite3_step(statement) == SQLITE_ROW) {
        const auto* value =
            sqlite3_column_text(statement, 0);

        matches =
            value != nullptr &&
            expected ==
                reinterpret_cast<const char*>(value);
    }

    const int finalized = sqlite3_finalize(statement);

    return matches && finalized == SQLITE_OK;
}

bool validate_v2(sqlite3* db)
{
    return
        scalar_equals(
            db, "PRAGMA user_version;", "2"
        ) &&
        scalar_equals(
            db, "PRAGMA integrity_check;", "ok"
        ) &&
        scalar_equals(
            db,
            "SELECT COUNT(*) FROM sqlite_master "
            "WHERE type='table' AND name IN "
            "('health_report_replay_state', "
            "'health_report_relay_authorization', "
            "'health_report_epoch_history');",
            "3"
        ) &&
        scalar_equals(
            db,
            "SELECT COUNT(*) FROM sqlite_master "
            "WHERE type='index' AND "
            "name='health_report_one_active_epoch';",
            "1"
        );
}

} // namespace

int main(int argc, char** argv)
{
    using namespace aegis::persistence;

    if (argc != 5 ||
        std::string(argv[1]) != "--config" ||
        std::string(argv[3]) != "--migrate") {
        std::cerr
            << "Usage: aegis-db-migrate --config "
            << "/absolute/path/storage-policy.conf "
            << "--migrate /absolute/path/replay.db\n";
        return EXIT_FAILURE;
    }

    const std::string config_path(argv[2]);
    const std::string path(argv[4]);

    SqliteStoragePolicy policy{};

    const auto config_result =
        load_storage_policy_config(config_path, policy);

    if (config_result != StoragePolicyConfigResult::success) {
        std::cerr
            << "Migration refused: storage policy "
            << "configuration validation failed "
            << "(result="
            << static_cast<int>(config_result)
            << ")\n";
        return EXIT_FAILURE;
    }

    ManagedSqliteConnection connection;

    const auto result = connection.initialize(
        path,
        SqliteOpenPolicy::existing_only,
        policy
    );

    if (result != SqliteInitializationResult::success) {
        std::cerr
            << "Migration refused: storage, schema, "
            << "or integrity validation failed\n";
        return EXIT_FAILURE;
    }

    sqlite3* db = connection.get();

    if (db == nullptr) {
        return EXIT_FAILURE;
    }

    if (!execute(db, "BEGIN IMMEDIATE;")) {
        std::cerr
            << "Migration failed: transaction unavailable\n";
        return EXIT_FAILURE;
    }

    const std::string migration(
        replay_schema_v2_migration
    );

    const bool applied =
        execute(db, migration.c_str()) &&
        execute(db, "PRAGMA user_version=2;") &&
        validate_v2(db);

    if (!applied) {
        const bool rolled_back =
            execute(db, "ROLLBACK;");

        std::cerr
            << "Migration failed; rollback "
            << (rolled_back ? "succeeded" : "failed")
            << '\n';

        return EXIT_FAILURE;
    }

    if (!execute(db, "COMMIT;")) {
        (void)execute(db, "ROLLBACK;");

        std::cerr
            << "Migration failed: commit error\n";
        return EXIT_FAILURE;
    }

    if (!validate_v2(db)) {
        std::cerr
            << "Migration failed: post-commit validation\n";
        return EXIT_FAILURE;
    }

    connection.close();

    std::cout
        << "PASS: Database migrated from V1 to V2\n";

    return EXIT_SUCCESS;
}
