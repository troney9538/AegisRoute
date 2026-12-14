#include <aegis/persistence/managed_sqlite_connection.hpp>
#include <aegis/persistence/replay_schema.hpp>
#include <aegis/persistence/replay_schema_v2.hpp>
#include <aegis/persistence/replay_schema_v3.hpp>

#include <sqlite3.h>

#include <unistd.h>
#include <sys/stat.h>

#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

using namespace aegis::persistence;

namespace {

int checks = 0;
int failures = 0;

void check(bool condition, std::string_view description)
{
    ++checks;

    if (!condition)
        ++failures;

    std::cout
        << (condition ? "PASS: " : "FAIL: ")
        << description << '\n';
}

void execute(sqlite3* db, const std::string& sql)
{
    char* error = nullptr;

    const int rc = sqlite3_exec(
        db, sql.c_str(), nullptr, nullptr, &error
    );

    if (rc != SQLITE_OK) {
        const std::string message =
            error != nullptr ? error : "SQLite failure";

        sqlite3_free(error);
        throw std::runtime_error(message);
    }
}

std::string create_fixture(
    const std::filesystem::path& directory,
    const std::string& name,
    int version,
    const std::string& mutation = ""
)
{
    const auto path = directory / (name + ".db");

    sqlite3* db = nullptr;

    if (sqlite3_open_v2(
            path.c_str(),
            &db,
            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE |
                SQLITE_OPEN_NOFOLLOW,
            nullptr
        ) != SQLITE_OK) {
        if (db != nullptr)
            sqlite3_close(db);

        throw std::runtime_error("Fixture open failed");
    }

    try {
        execute(db, std::string(replay_schema_v1));

        if (version >= 2)
            execute(
                db, std::string(replay_schema_v2_migration)
            );

        if (version >= 3)
            execute(
                db, std::string(replay_schema_v3_migration)
            );

        if (!mutation.empty())
            execute(db, mutation);

        execute(
            db,
            "PRAGMA user_version=" +
                std::to_string(version) + ";"
        );
    } catch (...) {
        sqlite3_close(db);
        throw;
    }

    if (sqlite3_close(db) != SQLITE_OK)
        throw std::runtime_error("Fixture close failed");

    if (::chmod(path.c_str(), 0600) != 0)
        throw std::runtime_error("Fixture chmod failed");

    return path.string();
}

bool initialize_expected(
    const std::string& path,
    int expected_version,
    SqliteInitializationResult expected_result
)
{
    const SqliteStoragePolicy storage{
        .database_owner = ::geteuid(),
        .trusted_administrator = std::nullopt,
        .approved_administrative_paths = {}
    };

    ManagedSqliteConnection connection;

    const auto result = connection.initialize(
        path,
        SqliteOpenPolicy::existing_only,
        storage,
        expected_version
    );

    const bool accessible =
        connection.get() != nullptr;

    return result == expected_result &&
        accessible ==
            (expected_result ==
                SqliteInitializationResult::success);
}

} // namespace

int main()
{
    try {
        const char* home = std::getenv("HOME");

        if (home == nullptr || home[0] != '/')
            throw std::runtime_error("HOME unavailable");

        std::string pattern =
            std::string(home) +
            "/.aegis-v3-regression.XXXXXXXX";

        std::vector<char> buffer(
            pattern.begin(), pattern.end()
        );
        buffer.push_back('\0');

        char* created = ::mkdtemp(buffer.data());

        if (created == nullptr)
            throw std::runtime_error(
                "Cannot create private test directory"
            );

        const std::filesystem::path directory(created);

        std::cout << "Fixture directory: "
                  << directory << '\n';

        using R = SqliteInitializationResult;

        const auto v1 = create_fixture(
            directory, "valid-v1", 1
        );

        const auto v2 = create_fixture(
            directory, "valid-v2", 2
        );

        const auto v3 = create_fixture(
            directory, "valid-v3", 3
        );

        check(
            initialize_expected(v1, 1, R::success),
            "Explicit V1 initialization succeeds"
        );

        check(
            initialize_expected(v2, 2, R::success),
            "Explicit V2 initialization succeeds"
        );

        check(
            initialize_expected(v3, 3, R::success),
            "Explicit V3 initialization succeeds"
        );

        {
            const SqliteStoragePolicy storage{
                .database_owner = ::geteuid(),
                .trusted_administrator = std::nullopt,
                .approved_administrative_paths = {}
            };

            ManagedSqliteConnection connection;

            const auto result = connection.initialize(
                v1,
                SqliteOpenPolicy::existing_only,
                storage
            );

            check(
                result == R::success &&
                    connection.get() != nullptr,
                "Default initialization remains V1"
            );
        }

        check(
            initialize_expected(
                v2, 3, R::schema_invalid
            ),
            "V2 database rejected as V3"
        );

        check(
            initialize_expected(
                v3, 2, R::schema_invalid
            ),
            "V3 database rejected as V2"
        );

        check(
            initialize_expected(
                v3, 1, R::schema_invalid
            ),
            "V3 database rejected as V1"
        );

        const auto missing = create_fixture(
            directory,
            "missing-trigger",
            3,
            "DROP TRIGGER "
            "trusted_reporter_historical_scope_seal;"
        );

        check(
            initialize_expected(
                missing, 3, R::schema_invalid
            ),
            "Missing V3 security trigger rejected"
        );

        const auto weakened = create_fixture(
            directory,
            "weakened-trigger",
            3,
            "DROP TRIGGER "
            "trusted_reporter_historical_scope_seal;"
            "CREATE TRIGGER "
            "trusted_reporter_historical_scope_seal "
            "BEFORE INSERT ON "
            "trusted_reporter_credential_relays "
            "BEGIN SELECT 1; END;"
        );

        check(
            initialize_expected(
                weakened, 3, R::schema_invalid
            ),
            "Weakened V3 security trigger rejected"
        );

        const auto extra = create_fixture(
            directory,
            "unexpected-table",
            3,
            "CREATE TABLE unexpected_state "
            "(id INTEGER);"
        );

        check(
            initialize_expected(
                extra, 3, R::schema_invalid
            ),
            "Unexpected V3 table rejected"
        );

        check(
            initialize_expected(
                v3, 4, R::schema_invalid
            ),
            "Unsupported schema version rejected"
        );

        {
            const SqliteStoragePolicy storage{
                .database_owner = ::geteuid(),
                .trusted_administrator = std::nullopt,
                .approved_administrative_paths = {}
            };

            ManagedSqliteConnection connection;

            const auto result = connection.initialize(
                v3,
                SqliteOpenPolicy::explicit_provisioning,
                storage,
                3
            );

            check(
                result == R::invalid_lifecycle &&
                    connection.get() == nullptr,
                "Implicit provisioning rejected"
            );
        }

        std::cout << "\n";
        std::cout << "Checks: " << checks << '\n';
        std::cout << "Failures: " << failures << '\n';

        if (checks != 12 || failures != 0)
            return 1;

        std::cout << "V3 MANAGED SQLITE REGRESSION: PASS\n";
        return 0;

    } catch (const std::exception& error) {
        std::cerr
            << "FAIL: Runtime fixture error: "
            << error.what() << '\n';

        return 1;
    }
}
