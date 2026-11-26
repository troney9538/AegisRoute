#include <aegis/persistence/sqlite_trusted_reporter_store_v3.hpp>
#include <aegis/persistence/replay_schema_v3.hpp>
#include <sqlite3.h>

#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string>
#include <string_view>

using namespace aegis::persistence;

namespace {

int checks = 0;
int failures = 0;

void check(bool ok, const char* name)
{
    ++checks;
    if (!ok)
        ++failures;
    std::cout << (ok ? "PASS: " : "FAIL: ")
              << name << '\n';
}

bool exec(sqlite3* db, const char* sql)
{
    return sqlite3_exec(
        db, sql, nullptr, nullptr, nullptr
    ) == SQLITE_OK;
}

sqlite3* fresh()
{
    sqlite3* db = nullptr;

    if (sqlite3_open_v2(
            ":memory:", &db,
            SQLITE_OPEN_READWRITE |
            SQLITE_OPEN_CREATE |
            SQLITE_OPEN_FULLMUTEX,
            nullptr) != SQLITE_OK) {
        if (db)
            sqlite3_close(db);
        return nullptr;
    }

    const std::string schema(
        replay_schema_v3_migration
    );

    if (!exec(db, "PRAGMA foreign_keys=ON;") ||
        !exec(db, schema.c_str())) {
        sqlite3_close(db);
        return nullptr;
    }

    return db;
}

TrustedReporterCredentialV3 credential()
{
    TrustedReporterCredentialV3 c{};
    c.reporter_id = "reporter-A";
    c.version = 1;
    c.not_before_ms = 1000;
    c.not_after_ms = 9000;
    c.authorized_relays.insert("relay-A");
    c.public_keys.ed25519.fill(0x11);
    c.public_keys.ml_dsa_65.fill(0x22);
    return c;
}

enum class Fault {
    insert,
    read,
    update,
    commit
};

struct FaultConfig {
    Fault fault;
    bool triggered{false};
};

int authorizer(
    void* context,
    int action,
    const char* object,
    const char*,
    const char*,
    const char*)
{
    auto& config =
        *static_cast<FaultConfig*>(context);

    const std::string_view name =
        object ? object : "";

    bool deny = false;

    switch (config.fault) {
    case Fault::insert:
        deny = action == SQLITE_INSERT &&
            name == "trusted_reporter_credential_history";
        break;

    case Fault::read:
        deny = action == SQLITE_READ &&
            name == "trusted_reporter_identity_state";
        break;

    case Fault::update:
        deny = action == SQLITE_UPDATE &&
            name == "trusted_reporter_identity_state";
        break;

    case Fault::commit:
        deny = action == SQLITE_TRANSACTION &&
            name == "COMMIT";
        break;
    }

    if (deny) {
        config.triggered = true;
        return SQLITE_DENY;
    }

    return SQLITE_OK;
}

bool zero_keys(
    const aegis::crypto::HybridPublicKeys& keys)
{
    for (auto b : keys.ed25519)
        if (b != 0)
            return false;
    for (auto b : keys.ml_dsa_65)
        if (b != 0)
            return false;
    return true;
}

bool count_zero(sqlite3* db)
{
    sqlite3_stmt* s = nullptr;
    const char* sql =
        "SELECT count(*) FROM "
        "trusted_reporter_credential_history;";

    if (sqlite3_prepare_v2(
            db, sql, -1, &s, nullptr) != SQLITE_OK)
        return false;

    const bool ok =
        sqlite3_step(s) == SQLITE_ROW &&
        sqlite3_column_int(s, 0) == 0;

    return sqlite3_finalize(s) == SQLITE_OK && ok;
}

} // namespace

int main()
{
    {
        sqlite3* db = fresh();
        if (!db) return EXIT_FAILURE;

        FaultConfig fault{Fault::insert};
        SqliteTrustedReporterStoreV3 store(db);

        check(
            sqlite3_set_authorizer(
                db, authorizer, &fault) == SQLITE_OK,
            "Install write-failure injection"
        );

        check(
            store.install(credential()) ==
                TrustedReporterStoreResultV3::storage_error,
            "Denied credential INSERT returns storage error"
        );

        check(fault.triggered, "INSERT fault triggered");

        check(
            sqlite3_set_authorizer(db, nullptr, nullptr)
                == SQLITE_OK,
            "Remove write-failure injection"
        );

        check(
            count_zero(db),
            "Failed installation leaves no credential history"
        );

        check(
            store.install(credential()) ==
                TrustedReporterStoreResultV3::storage_error,
            "Store remains quarantined after write failure"
        );

        check(sqlite3_close(db) == SQLITE_OK,
              "Close write-failure database");
    }

    {
        sqlite3* db = fresh();
        if (!db) return EXIT_FAILURE;

        SqliteTrustedReporterStoreV3 store(db);

        check(
            store.install(credential()) ==
                TrustedReporterStoreResultV3::applied,
            "Prepare active credential for read fault"
        );

        FaultConfig fault{Fault::read};

        check(
            sqlite3_set_authorizer(
                db, authorizer, &fault) == SQLITE_OK,
            "Install read-failure injection"
        );

        aegis::crypto::HybridPublicKeys keys{};
        keys.ed25519.fill(0xff);

        check(
            !store.resolve(
                "reporter-A", "relay-A", 2000, keys
            ) && zero_keys(keys),
            "Denied SELECT fails closed and clears keys"
        );

        check(fault.triggered, "SELECT fault triggered");

        check(
            sqlite3_set_authorizer(db, nullptr, nullptr)
                == SQLITE_OK,
            "Remove read-failure injection"
        );

        check(
            !store.resolve(
                "reporter-A", "relay-A", 2000, keys
            ) && zero_keys(keys),
            "Read failure quarantines store"
        );

        check(sqlite3_close(db) == SQLITE_OK,
              "Close read-failure database");
    }

    {
        sqlite3* db = fresh();
        if (!db) return EXIT_FAILURE;

        SqliteTrustedReporterStoreV3 store(db);

        check(
            store.install(credential()) ==
                TrustedReporterStoreResultV3::applied,
            "Prepare active credential for revocation fault"
        );

        FaultConfig fault{Fault::update};

        check(
            sqlite3_set_authorizer(
                db, authorizer, &fault) == SQLITE_OK,
            "Install UPDATE-failure injection"
        );

        check(
            store.revoke("reporter-A", 3000) ==
                TrustedReporterStoreResultV3::storage_error,
            "Denied revocation UPDATE returns storage error"
        );

        check(fault.triggered, "UPDATE fault triggered");

        check(
            sqlite3_set_authorizer(db, nullptr, nullptr)
                == SQLITE_OK,
            "Remove UPDATE-failure injection"
        );

        check(
            store.revoke("reporter-A", 3000) ==
                TrustedReporterStoreResultV3::storage_error,
            "Revocation failure quarantines store"
        );

        check(sqlite3_close(db) == SQLITE_OK,
              "Close revocation-failure database");
    }

    {
        sqlite3* db = fresh();
        if (!db) return EXIT_FAILURE;

        FaultConfig fault{Fault::commit};
        SqliteTrustedReporterStoreV3 store(db);

        check(
            sqlite3_set_authorizer(
                db, authorizer, &fault) == SQLITE_OK,
            "Install COMMIT-failure injection"
        );

        check(
            store.install(credential()) ==
                TrustedReporterStoreResultV3::storage_error,
            "Denied COMMIT returns storage error"
        );

        check(fault.triggered, "COMMIT fault triggered");

        check(
            sqlite3_set_authorizer(db, nullptr, nullptr)
                == SQLITE_OK,
            "Remove COMMIT-failure injection"
        );

        check(
            sqlite3_get_autocommit(db) != 0,
            "Failed COMMIT leaves no active transaction"
        );

        check(
            count_zero(db),
            "Failed COMMIT leaves no credential history"
        );

        check(
            store.install(credential()) ==
                TrustedReporterStoreResultV3::storage_error,
            "COMMIT failure quarantines store"
        );

        check(sqlite3_close(db) == SQLITE_OK,
              "Close commit-failure database");
    }

    std::cout << "==========================================\n";
    std::cout << "CHECKS: " << checks << '\n';
    std::cout << "FAILURES: " << failures << '\n';

    return failures == 0
        ? EXIT_SUCCESS
        : EXIT_FAILURE;
}
