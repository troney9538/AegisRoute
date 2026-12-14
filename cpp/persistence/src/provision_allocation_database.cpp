#include <aegis/persistence/allocation_replay_schema.hpp>
#include <aegis/persistence/managed_sqlite_connection.hpp>
#include <aegis/persistence/sqlite_parent_validation.hpp>
#include <aegis/persistence/sqlite_storage_policy_config.hpp>
#include <aegis/persistence/sqlite_path_validation.hpp>

#include <sqlite3.h>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>

namespace {

bool execute(sqlite3* db, const char* sql)
{
    return sqlite3_exec(
        db, sql, nullptr, nullptr, nullptr
    ) == SQLITE_OK;
}

} // namespace

int main(int argc, char** argv)
{
    using namespace aegis::persistence;

    if (argc != 5 ||
        std::string(argv[1]) != "--config" ||
        std::string(argv[3]) != "--create") {
        std::cerr
            << "Usage: aegis-allocation-db-provision --config "
            << "/absolute/path/storage-policy.conf "
            << "--create /absolute/path/database.db\n";
        return EXIT_FAILURE;
    }

    SqliteStoragePolicy policy{};
    const auto config_result =
        load_storage_policy_config(argv[2], policy);

    if (config_result != StoragePolicyConfigResult::success) {
        std::cerr << "Storage policy configuration rejected\n";
        return EXIT_FAILURE;
    }

    const std::string path(argv[4]);

    if (!is_valid_sqlite_database_path(path)) {
        std::cerr << "Invalid database path\n";
        return EXIT_FAILURE;
    }

    const std::filesystem::path database_path(path);



    if (validate_sqlite_parents(
            database_path,
            policy.database_owner,
            policy.trusted_administrator,
            policy.approved_administrative_paths
        ) != SqliteParentValidationResult::valid) {
        std::cerr << "Untrusted database parent directory\n";
        return EXIT_FAILURE;
    }

    const int fd = ::open(
        path.c_str(),
        O_CREAT | O_EXCL | O_RDWR | O_NOFOLLOW | O_CLOEXEC,
        S_IRUSR | S_IWUSR
    );

    if (fd < 0) {
        std::cerr
            << "Database creation refused: "
            << path << '\n';

        return EXIT_FAILURE;
    }

    if (::close(fd) != 0) {
        std::cerr << "Database file close failed\n";
        return EXIT_FAILURE;
    }

    sqlite3* db = nullptr;

    const int flags =
        SQLITE_OPEN_READWRITE |
        SQLITE_OPEN_FULLMUTEX |
        SQLITE_OPEN_NOFOLLOW;

    if (sqlite3_open_v2(
            path.c_str(), &db, flags, nullptr
        ) != SQLITE_OK || db == nullptr) {

        if (db != nullptr) {
            sqlite3_close_v2(db);
        }

        std::cerr << "SQLite open failed\n";
        return EXIT_FAILURE;
    }

    const std::string schema(allocation_replay_schema);
    const std::string version =
        "PRAGMA user_version=" +
        std::to_string(allocation_schema_version) + ";";
    const std::string application =
        "PRAGMA application_id=" +
        std::to_string(allocation_application_id) + ";";

    const bool success =
        execute(db, "PRAGMA journal_mode=WAL;") &&
        execute(db, "PRAGMA synchronous=FULL;") &&
        execute(db, "PRAGMA foreign_keys=ON;") &&
        execute(db, "BEGIN IMMEDIATE;") &&
        execute(db, schema.c_str()) &&
        execute(db, version.c_str()) &&
        execute(db, application.c_str()) &&
        execute(db, "COMMIT;");

    const int close_result = sqlite3_close(db);

    if (!success || close_result != SQLITE_OK) {
        std::cerr << "Database provisioning failed\n";
        return EXIT_FAILURE;
    }

    ManagedSqliteConnection verified;

    if (verified.initialize(
            path,
            SqliteOpenPolicy::existing_only,
            policy,
            allocation_schema_version) !=
                SqliteInitializationResult::success) {
        std::cerr << "Provisioned database validation failed\n";
        return EXIT_FAILURE;
    }

    verified.close();

    std::cout
        << "PASS: Allocation replay database provisioned\n"
        << "Path: " << path << '\n';

    return EXIT_SUCCESS;
}
