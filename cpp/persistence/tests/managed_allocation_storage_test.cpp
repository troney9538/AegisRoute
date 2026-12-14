#include <aegis/persistence/native_allocation_storage.hpp>
#include <aegis/persistence/replay_schema.hpp>

#include <sqlite3.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>

#include <sys/stat.h>
#include <unistd.h>

using namespace aegis::persistence;

namespace fs = std::filesystem;

namespace {

int passed = 0;
int failed = 0;

void check(bool condition, const char* message)
{
    std::cout << (condition ? "PASS: " : "FAIL: ")
              << message << '\n';

    if (condition)
        ++passed;
    else
        ++failed;
}

void execute(sqlite3* db, const std::string& sql)
{
    if (sqlite3_exec(
            db, sql.c_str(), nullptr,
            nullptr, nullptr) != SQLITE_OK) {
        throw std::runtime_error("Fixture SQL failed");
    }
}

void fixture(
    const fs::path& path,
    const std::string& schema = allocation_replay_schema,
    int version = allocation_schema_version,
    int application = allocation_application_id)
{
    sqlite3* db = nullptr;

    if (sqlite3_open_v2(
            path.c_str(), &db,
            SQLITE_OPEN_READWRITE |
            SQLITE_OPEN_CREATE |
            SQLITE_OPEN_NOFOLLOW,
            nullptr) != SQLITE_OK) {
        if (db != nullptr)
            sqlite3_close(db);
        throw std::runtime_error("Fixture open failed");
    }

    try {
        execute(db, schema);
        execute(db, "PRAGMA user_version=" +
            std::to_string(version) + ";");
        execute(db, "PRAGMA application_id=" +
            std::to_string(application) + ";");
    } catch (...) {
        sqlite3_close(db);
        throw;
    }

    if (sqlite3_close(db) != SQLITE_OK ||
        ::chmod(path.c_str(), 0600) != 0) {
        throw std::runtime_error("Fixture close failed");
    }
}

} // namespace

int main()
{
    try {
        ::umask(0077);

        const char* home = std::getenv("HOME");

        if (home == nullptr)
            return EXIT_FAILURE;

        std::string pattern =
            std::string(home) +
            "/aegis-managed-allocation-XXXXXX";

        if (::mkdtemp(pattern.data()) == nullptr)
            return EXIT_FAILURE;

        struct Cleanup {
            fs::path path;
            ~Cleanup() {
                std::error_code error;
                fs::remove_all(path, error);
            }
        } cleanup{pattern};

        const SqliteStoragePolicy policy{
            .database_owner = ::geteuid(),
            .trusted_administrator = std::nullopt,
            .approved_administrative_paths = {}
        };

        using Result = SqliteInitializationResult;
        using Replay = ReplayAcceptanceResult;

        const auto rejected = [&](const fs::path& path) {
            NativeAllocationStorage storage;
            return storage.initialize(
                path.string(), policy) != Result::success &&
                storage.get() == nullptr;
        };

        const auto missing = cleanup.path / "missing.db";

        check(rejected(missing),
              "Missing database rejected");

        check(!fs::exists(missing),
              "Runtime never creates missing database");

        const auto valid = cleanup.path / "valid.db";
        fixture(valid);

        {
            NativeAllocationStorage storage;

            check(storage.initialize(
                      valid.string(), policy) == Result::success,
                  "Managed allocation database initialized");

            if (storage.get() == nullptr)
                return EXIT_FAILURE;

            check(storage.get()->consume(41001) ==
                      Replay::accepted,
                  "Managed replay acceptance");

            check(storage.get()->consume(41001) ==
                      Replay::rejected,
                  "Managed duplicate rejection");

            check(storage.initialize(
                      valid.string(), policy) ==
                          Result::invalid_lifecycle,
                  "Active storage cannot be reinitialized");
        }

        {
            NativeAllocationStorage storage;

            check(storage.initialize(
                      valid.string(), policy) == Result::success,
                  "Managed database reopened");

            if (storage.get() == nullptr)
                return EXIT_FAILURE;

            check(storage.get()->consume(41001) ==
                      Replay::rejected,
                  "Replay rejected after managed reopen");

            check(storage.get()->consume(41002) ==
                      Replay::accepted,
                  "Fresh circuit accepted after reopen");
        }

        const auto wrong_version =
            cleanup.path / "wrong-version.db";

        fixture(wrong_version,
                allocation_replay_schema, 1);

        check(rejected(wrong_version),
              "Wrong schema version rejected");

        const auto wrong_application =
            cleanup.path / "wrong-application.db";

        fixture(wrong_application,
                allocation_replay_schema,
                allocation_schema_version, 0);

        check(rejected(wrong_application),
              "Wrong application identifier rejected");

        const auto extra = cleanup.path / "extra.db";

        fixture(extra,
                std::string(allocation_replay_schema) +
                "CREATE TABLE unexpected(value TEXT);");

        check(rejected(extra),
              "Unexpected schema object rejected");

        const auto weak = cleanup.path / "weak.db";

        fixture(weak,
                "CREATE TABLE consumed_native_allocations("
                "circuit_id BLOB PRIMARY KEY);");

        check(rejected(weak),
              "Weakened schema rejected");

        const auto legacy = cleanup.path / "legacy.db";

        fixture(legacy, std::string(replay_schema_v1), 1, 0);

        check(rejected(legacy),
              "Legacy Controller database rejected");

        const auto corrupt = cleanup.path / "corrupt.db";

        {
            std::ofstream output(corrupt);
            output << "Not a SQLite database";
        }

        ::chmod(corrupt.c_str(), 0600);

        check(rejected(corrupt),
              "Corrupt database rejected");

        const auto empty = cleanup.path / "empty.db";

        {
            std::ofstream output(empty);
        }

        ::chmod(empty.c_str(), 0600);

        check(rejected(empty),
              "Empty existing database rejected");

        const auto unsafe = cleanup.path / "unsafe.db";
        fixture(unsafe);
        ::chmod(unsafe.c_str(), 0644);

        check(rejected(unsafe),
              "Unsafe database permissions rejected");

        const auto link = cleanup.path / "symlink.db";

        fs::create_symlink(valid, link);

        check(rejected(link),
              "Symbolic link rejected");

        const auto hard = cleanup.path / "hardlink.db";

        fs::create_hard_link(valid, hard);

        check(rejected(hard),
              "Hard-linked database rejected");

        fs::remove(hard);

        const auto unsafe_parent =
            cleanup.path / "unsafe-parent";

        fs::create_directory(unsafe_parent);

        const auto unsafe_child =
            unsafe_parent / "allocation.db";

        fixture(unsafe_child);
        ::chmod(unsafe_parent.c_str(), 0777);

        check(rejected(unsafe_child),
              "Writable untrusted parent rejected");

        ::chmod(unsafe_parent.c_str(), 0700);

        {
            NativeAllocationStorage storage;

            auto wrong_owner = policy;
            wrong_owner.database_owner =
                ::geteuid() == 0 ? 1 : 0;

            check(storage.initialize(
                      valid.string(), wrong_owner) !=
                          Result::success &&
                      storage.get() == nullptr,
                  "Incorrect runtime identity rejected");
        }

        {
            ManagedSqliteConnection connection;

            check(connection.initialize(
                      valid.string(),
                      SqliteOpenPolicy::existing_only,
                      policy, 1) != Result::success,
                  "Allocation database not accepted as V1");
        }

        {
            NativeAllocationStorage storage;

            check(storage.initialize(
                      valid.string(),
                      cleanup.path / "missing-policy.conf") !=
                          Result::success,
                  "Missing trusted configuration rejected");
        }

        std::cout << "\nPassed: " << passed
                  << "\nFailed: " << failed << '\n';

        return failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;

    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return EXIT_FAILURE;
    }
}
