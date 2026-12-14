#include <aegis/control/health_report_coordinator_v2.hpp>

#include <aegis/crypto/hybrid_signature.hpp>
#include <aegis/persistence/replay_schema_v2.hpp>
#include <aegis/persistence/sqlite_reporter_authorization_v2.hpp>

#include <sqlite3.h>

#include <chrono>
#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

using namespace aegis;

struct TestKeys final : control::TrustedReporterKeysV2 {
    crypto::HybridPublicKeys keys{};
    bool enabled{true};

    bool resolve(
        std::string_view id,
        std::string_view relay_id,
        std::uint64_t,
        crypto::HybridPublicKeys& out) const override
    {
        out = {};

        if (!enabled ||
            id != "reporter-A" ||
            relay_id != "relay-A")
            return false;

        out = keys;
        return true;
    }
};

int main()
{
    int checks = 0;
    bool ok = true;

    auto check = [&](bool result, const char* label) {
        ++checks;
        std::cout << (result ? "PASS: " : "FAIL: ")
                  << label << '\n';
        ok &= result;
    };

    sqlite3* db = nullptr;

    if (sqlite3_open(":memory:", &db) != SQLITE_OK)
        return 1;

    const char* v1 =
        "CREATE TABLE health_report_replay_state ("
        "reporter_id TEXT NOT NULL,"
        "reporting_epoch TEXT NOT NULL,"
        "highest_sequence BLOB NOT NULL,"
        "PRIMARY KEY(reporter_id, reporting_epoch)"
        ") WITHOUT ROWID;";

    if (sqlite3_exec(db, v1, nullptr, nullptr, nullptr) != SQLITE_OK ||
        sqlite3_exec(
            db,
            std::string(
                persistence::replay_schema_v2_migration).c_str(),
            nullptr, nullptr, nullptr) != SQLITE_OK)
        return 2;

    persistence::SqliteReporterAuthorizationV2 authorization(db);
    persistence::SqliteReplayStateStoreV2 replay(db);

    if (authorization.authorize("reporter-A", "relay-A") !=
            persistence::AuthorizationResult::applied ||
        authorization.issue_epoch(
            "reporter-A", "report-epoch-A", 1000) !=
            persistence::AuthorizationResult::applied)
        return 3;

    crypto::Ed25519KeyPair ed{};
    crypto::MlDsa65KeyPair ml{};

    if (!crypto::ed25519_generate_key_pair(ed) ||
        !crypto::ml_dsa_65_generate_key_pair(ml))
        return 4;

    TestKeys keys;
    keys.keys = {ed.public_key, ml.public_key};

    control::RelayHealthRegistry registry;
    control::RelayHealthIntake intake(registry);
    control::HealthReportTimestampFreshnessV2 freshness(60000, 5000);

    control::HealthReportCoordinatorV2 coordinator(
        keys, freshness, replay, intake);

    const auto steady = std::chrono::steady_clock::now();

    control::SignedHealthReportFieldsV2 fields{};
    fields.reporter_id = "reporter-A";
    fields.reporting_epoch = "report-epoch-A";
    fields.sequence_number = 1;
    fields.generated_at_unix_ms = 100000;
    fields.report.relay_id = "relay-A";
    fields.report.status = control::RelayHealthStatus::healthy;
    fields.report.round_trip_time = std::chrono::milliseconds(15);

    auto sign = [&](crypto::HybridSignature& signature) {
        std::vector<std::uint8_t> message;

        return control::encode_health_report_message_v2(
                   fields, message) &&
               crypto::hybrid_sign(
                   ed.private_key,
                   ml.private_key,
                   message,
                   signature);
    };

    crypto::HybridSignature signature{};

    if (!sign(signature))
        return 5;

    using R = control::HealthReportCoordinatorResultV2;

    check(
        coordinator.process(
            fields, signature, "reporter-A", 100000, steady)
            == R::applied,
        "Valid signed report applied");

    check(registry.size() == 1,
          "Registry updated");

    check(
        coordinator.process(
            fields, signature, "reporter-A", 100000,
            steady + std::chrono::seconds(1))
            == R::rejected,
        "Duplicate report rejected");

    auto bad_signature = signature;
    bad_signature.ml_dsa_65[0] ^= 1;

    fields.sequence_number = 2;

    check(
        coordinator.process(
            fields, bad_signature, "reporter-A", 100000,
            steady + std::chrono::seconds(2))
            == R::rejected,
        "Tampered ML-DSA signature rejected");

    check(
        coordinator.process(
            fields, signature, "reporter-A", 100000,
            steady + std::chrono::seconds(2))
            == R::rejected,
        "Old signature cannot authenticate new sequence");

    if (!sign(signature))
        return 6;

    check(
        coordinator.process(
            fields, signature, "reporter-A", 200000,
            steady + std::chrono::seconds(2))
            == R::rejected,
        "Stale report rejected");

    keys.enabled = false;

    check(
        coordinator.process(
            fields, signature, "reporter-A", 100000,
            steady + std::chrono::seconds(2))
            == R::rejected,
        "Untrusted identity rejected");

    keys.enabled = true;

    check(
        coordinator.process(
            fields, signature, "reporter-A", 100000,
            steady + std::chrono::seconds(2))
            == R::applied,
        "Valid next sequence accepted");

    fields.sequence_number = 3;

    if (!sign(signature))
        return 7;

    check(
        coordinator.process(
            fields, signature, "reporter-A", 100000, steady)
            == R::accepted_but_not_applied,
        "Registry time regression reported");

    check(
        coordinator.process(
            fields, signature, "reporter-A", 100000,
            steady + std::chrono::seconds(3))
            == R::rejected,
        "Consumed sequence cannot be retried");

    fields.sequence_number = 4;

    if (!sign(signature))
        return 8;

    if (authorization.revoke_epoch(
            "reporter-A", "report-epoch-A", 200000) !=
        persistence::AuthorizationResult::applied)
        return 9;

    check(
        coordinator.process(
            fields, signature, "reporter-A", 100000,
            steady + std::chrono::seconds(4))
            == R::rejected,
        "Revoked reporting epoch rejected");

    if (sqlite3_close(db) != SQLITE_OK) {
        std::cerr << "FAIL: SQLite close\n";
        ok = false;
    }

    std::cout << "\nChecks: " << checks
              << "\nResult: " << (ok ? "PASS" : "FAIL")
              << '\n';

    return ok ? 0 : 1;
}
