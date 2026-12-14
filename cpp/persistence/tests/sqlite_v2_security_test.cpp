
#include <aegis/persistence/replay_schema_v2.hpp>
#include <aegis/persistence/sqlite_replay_state_store_v2.hpp>
#include <aegis/persistence/sqlite_reporter_authorization_v2.hpp>

#include <sqlite3.h>

#include <iostream>
#include <string>

using namespace aegis::persistence;

int main()
{
    sqlite3* db = nullptr;

    if (sqlite3_open(":memory:", &db) != SQLITE_OK) {
        std::cerr << "FAIL: SQLite initialization\n";
        if (db) sqlite3_close(db);
        return 1;
    }

    const char* v1 =
        "CREATE TABLE health_report_replay_state ("
        "reporter_id TEXT NOT NULL,"
        "reporting_epoch TEXT NOT NULL,"
        "highest_sequence BLOB NOT NULL,"
        "PRIMARY KEY(reporter_id, reporting_epoch)"
        ") WITHOUT ROWID;";

    if (sqlite3_exec(db, v1, nullptr, nullptr, nullptr) != SQLITE_OK) {
        std::cerr << "FAIL: V1 replay table creation\n";
        sqlite3_close(db);
        return 1;
    }

    const std::string migration(replay_schema_v2_migration);

    if (sqlite3_exec(
            db, migration.c_str(), nullptr, nullptr, nullptr
        ) != SQLITE_OK) {
        std::cerr << "FAIL: V2 schema migration\n";
        sqlite3_close(db);
        return 1;
    }

    SqliteReporterAuthorizationV2 auth(db);
    SqliteReplayStateStoreV2 replay(db);

    using A = AuthorizationResult;
    using R = ReplayAcceptanceResult;

    int failures = 0;
    int checks = 0;

    auto check = [&](bool condition, const char* description) {
        ++checks;

        std::cout
            << (condition ? "PASS: " : "FAIL: ")
            << description
            << '\n';

        if (!condition) {
            ++failures;
        }
    };

    check(
        replay.accept("reporter-1", "relay-1", "epoch-1", 1)
            == R::rejected,
        "Unauthorized reporter rejected"
    );

    check(
        auth.authorize("reporter-1", "relay-1") == A::applied,
        "Reporter authorization created"
    );

    check(
        replay.accept("reporter-1", "relay-1", "epoch-1", 1)
            == R::rejected,
        "Missing epoch rejected"
    );

    check(
        auth.issue_epoch("reporter-1", "epoch-1", 1000)
            == A::applied,
        "Epoch issued"
    );

    check(
        replay.accept("reporter-1", "relay-1", "epoch-1", 1)
            == R::accepted,
        "First sequence accepted"
    );

    check(
        replay.accept("reporter-1", "relay-1", "epoch-1", 1)
            == R::rejected,
        "Duplicate sequence rejected"
    );

    check(
        replay.accept("reporter-1", "relay-1", "epoch-1", 0)
            == R::rejected,
        "Zero sequence rejected"
    );

    check(
        replay.accept("reporter-1", "relay-1", "epoch-1", 3)
            == R::accepted,
        "Higher sequence accepted"
    );

    check(
        replay.accept("reporter-1", "relay-1", "epoch-1", 2)
            == R::rejected,
        "Older sequence rejected"
    );

    check(
        auth.revoke_authorization("reporter-1", "relay-1")
            == A::applied,
        "Relay authorization revoked"
    );

    check(
        replay.accept("reporter-1", "relay-1", "epoch-1", 4)
            == R::rejected,
        "Revoked authorization enforced"
    );

    check(
        auth.authorize("reporter-1", "relay-1")
            == A::applied,
        "Relay authorization restored"
    );

    check(
        replay.accept("reporter-1", "relay-1", "epoch-1", 3)
            == R::rejected,
        "Replay state preserved after reauthorization"
    );

    check(
        auth.revoke_epoch("reporter-1", "epoch-1", 2000)
            == A::applied,
        "Epoch revoked"
    );

    check(
        replay.accept("reporter-1", "relay-1", "epoch-1", 4)
            == R::rejected,
        "Revoked epoch enforced"
    );

    const int close_result = sqlite3_close(db);

    if (close_result != SQLITE_OK) {
        std::cerr << "FAIL: SQLite close\n";
        ++failures;
    }

    std::cout
        << "\nChecks: " << checks
        << "\nFailures: " << failures
        << '\n';

    return failures == 0 ? 0 : 1;
}
