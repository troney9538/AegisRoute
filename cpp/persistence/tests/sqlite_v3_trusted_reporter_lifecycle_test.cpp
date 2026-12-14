#include <aegis/persistence/sqlite_trusted_reporter_store_v3.hpp>
#include <aegis/persistence/replay_schema_v3.hpp>

#include <sqlite3.h>
#include <unistd.h>

#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <string>

using aegis::persistence::SqliteTrustedReporterStoreV3;
using aegis::persistence::TrustedReporterCredentialV3;
using aegis::persistence::TrustedReporterStoreResultV3;

namespace {

int checks = 0;
int failures = 0;

void check(bool condition, const char* label)
{
    ++checks;
    std::cout << (condition ? "PASS: " : "FAIL: ")
              << label << '\n';

    if (!condition)
        ++failures;
}

bool exec(sqlite3* db, const char* sql)
{
    return sqlite3_exec(
        db, sql, nullptr, nullptr, nullptr
    ) == SQLITE_OK;
}

TrustedReporterCredentialV3 credential(
    std::uint64_t version,
    std::uint8_t marker)
{
    TrustedReporterCredentialV3 c{};
    c.reporter_id = "reporter-A";
    c.version = version;
    c.not_before_ms = 1000;
    c.not_after_ms = 9000;
    c.authorized_relays.insert("relay-A");

    c.public_keys.ed25519.fill(marker);
    c.public_keys.ml_dsa_65.fill(marker);

    return c;
}

bool key_is(
    const aegis::crypto::HybridPublicKeys& keys,
    std::uint8_t marker)
{
    for (auto byte : keys.ed25519)
        if (byte != marker)
            return false;

    for (auto byte : keys.ml_dsa_65)
        if (byte != marker)
            return false;

    return true;
}

bool cleared(
    const aegis::crypto::HybridPublicKeys& keys)
{
    return key_is(keys, 0);
}

sqlite3* open_database(const char* path)
{
    sqlite3* db = nullptr;

    const int rc = sqlite3_open_v2(
        path,
        &db,
        SQLITE_OPEN_READWRITE |
            SQLITE_OPEN_CREATE |
            SQLITE_OPEN_FULLMUTEX,
        nullptr
    );

    if (rc != SQLITE_OK) {
        if (db)
            sqlite3_close(db);
        return nullptr;
    }

    if (!exec(db, "PRAGMA foreign_keys=ON;")) {
        sqlite3_close(db);
        return nullptr;
    }

    return db;
}

} // namespace

int main(int argc, char** argv)
{
    (void)argc;
    (void)argv;

    char filename[] =
        "/tmp/aegis-credential-v3-test-XXXXXX";

    const int fd = mkstemp(filename);

    if (fd < 0)
        return EXIT_FAILURE;

    close(fd);

    struct DisposableDatabase {
        std::string path;

        ~DisposableDatabase()
        {
            (void)unlink(path.c_str());
        }
    } disposable{filename};

    sqlite3* db = open_database(
        disposable.path.c_str());

    if (!db) {
        std::cerr << "FAIL: Disposable database open\n";
        return EXIT_FAILURE;
    }

    const std::string schema(
        aegis::persistence::replay_schema_v3_migration
    );

    if (!exec(db, schema.c_str())) {
        std::cerr << "FAIL: V3 credential schema creation: "
                  << sqlite3_errmsg(db) << '\n';
        sqlite3_close(db);
        return EXIT_FAILURE;
    }

    {
        SqliteTrustedReporterStoreV3 store(db);
        aegis::crypto::HybridPublicKeys keys{};

        const auto first = credential(1, 0x11);

        check(
            store.install(first) ==
                TrustedReporterStoreResultV3::applied,
            "Initial credential installation"
        );

        check(
            store.resolve(
                "reporter-A", "relay-A", 2000, keys
            ) && key_is(keys, 0x11),
            "Authorized active credential resolution"
        );

        keys.ed25519.fill(0xff);

        check(
            !store.resolve(
                "reporter-A", "relay-B", 2000, keys
            ) && cleared(keys),
            "Unauthorized relay rejected and output cleared"
        );

        check(
            !store.resolve(
                "reporter-A", "relay-A", 999, keys
            ) && cleared(keys),
            "Credential not yet valid"
        );

        check(
            !store.resolve(
                "reporter-A", "relay-A", 9000, keys
            ) && cleared(keys),
            "Expired credential rejected"
        );

        check(
            store.install(first) ==
                TrustedReporterStoreResultV3::rejected,
            "Duplicate version rejected"
        );

        auto invalid = credential(2, 0x22);
        invalid.authorized_relays.clear();

        check(
            store.install(invalid) ==
                TrustedReporterStoreResultV3::rejected,
            "Empty relay scope rejected"
        );

        invalid = credential(2, 0x22);
        invalid.not_after_ms =
            std::numeric_limits<std::uint64_t>::max();

        check(
            store.install(invalid) ==
                TrustedReporterStoreResultV3::rejected,
            "Out-of-range SQLite timestamp rejected"
        );

        auto second = credential(2, 0x22);
        second.authorized_relays.insert("relay-B");

        check(
            store.install(second) ==
                TrustedReporterStoreResultV3::applied,
            "Credential rotation to version 2"
        );

        check(
            store.resolve(
                "reporter-A", "relay-B", 2000, keys
            ) && key_is(keys, 0x22),
            "New relay scope and rotated keys active"
        );

        check(
            store.resolve(
                "reporter-A", "relay-A", 2000, keys
            ) && key_is(keys, 0x22),
            "Old credential keys no longer returned"
        );

        check(
            store.install(first) ==
                TrustedReporterStoreResultV3::rejected,
            "Credential downgrade rejected"
        );

        check(
            store.revoke("reporter-A", 3000) ==
                TrustedReporterStoreResultV3::applied,
            "Identity permanently revoked"
        );

        keys.ed25519.fill(0xff);

        check(
            !store.resolve(
                "reporter-A", "relay-A", 4000, keys
            ) && cleared(keys),
            "Revoked identity cannot resolve keys"
        );

        check(
            store.install(credential(3, 0x33)) ==
                TrustedReporterStoreResultV3::rejected,
            "Rotation after revocation rejected"
        );

        check(
            store.revoke("reporter-A", 5000) ==
                TrustedReporterStoreResultV3::rejected,
            "Repeated revocation rejected"
        );
    }

    check(
        sqlite3_close(db) == SQLITE_OK,
        "Close disposable database"
    );

    db = open_database(disposable.path.c_str());

    if (!db) {
        std::cerr << "FAIL: Reopen disposable database\n";
        return EXIT_FAILURE;
    }

    {
        SqliteTrustedReporterStoreV3 store(db);
        aegis::crypto::HybridPublicKeys keys{};

        check(
            !store.resolve(
                "reporter-A", "relay-A", 6000, keys
            ) && cleared(keys),
            "Revocation persists after database reopening"
        );

        check(
            store.install(credential(4, 0x44)) ==
                TrustedReporterStoreResultV3::rejected,
            "Revoked identity cannot be restored after reopening"
        );
    }

    check(
        sqlite3_close(db) == SQLITE_OK,
        "Final database close"
    );

    std::cout << "==========================================\n";
    std::cout << "CHECKS: " << checks << '\n';
    std::cout << "FAILURES: " << failures << '\n';

    return failures == 0
        ? EXIT_SUCCESS
        : EXIT_FAILURE;
}
