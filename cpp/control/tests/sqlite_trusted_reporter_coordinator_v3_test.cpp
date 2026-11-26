#include <algorithm>
#include <aegis/control/health_report_coordinator_v2.hpp>
#include <aegis/control/sqlite_trusted_reporter_keys_v3.hpp>
#include <aegis/crypto/hybrid_signature.hpp>
#include <aegis/persistence/replay_schema_v2.hpp>
#include <aegis/persistence/replay_schema_v3.hpp>
#include <aegis/persistence/sqlite_trusted_reporter_store_v3.hpp>
#include <aegis/persistence/sqlite_reporter_authorization_v2.hpp>

#include <sqlite3.h>

#include <chrono>
#include <cstdint>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

using namespace aegis;

// Uses the production read-only durable V3 key adapter.

int main()
{
    int checks = 0;
    int failures = 0;

    auto check = [&](bool result, const char* label) {
        ++checks;
        if (!result)
            ++failures;

        std::cout << (result ? "PASS: " : "FAIL: ")
                  << label << '\n';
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
            nullptr, nullptr, nullptr) != SQLITE_OK ||
        sqlite3_exec(
            db,
            std::string(
                persistence::replay_schema_v3_migration).c_str(),
            nullptr, nullptr, nullptr) != SQLITE_OK)
        return 2;

    persistence::SqliteReporterAuthorizationV2 authorization(db);
    persistence::SqliteReplayStateStoreV2 replay(db);

    if (authorization.authorize("reporter-A", "relay-A") !=
            persistence::AuthorizationResult::applied ||
        authorization.issue_epoch(
            "reporter-A", "epoch-A", 1000) !=
            persistence::AuthorizationResult::applied)
        return 3;

    crypto::Ed25519KeyPair ed{};
    crypto::MlDsa65KeyPair ml{};

    if (!crypto::ed25519_generate_key_pair(ed) ||
        !crypto::ml_dsa_65_generate_key_pair(ml))
        return 4;

    persistence::SqliteTrustedReporterStoreV3 trusted_registry(db);

    persistence::TrustedReporterCredentialV3 credential{};
    credential.reporter_id = "reporter-A";
    credential.version = 1;
    credential.not_before_ms = 1000;
    credential.not_after_ms = 150000;
    credential.public_keys = {
        ed.public_key,
        ml.public_key
    };
    credential.authorized_relays.insert("relay-A");

    check(
        trusted_registry.install(credential) ==
            persistence::TrustedReporterStoreResultV3::applied,
        "Real generated hybrid credential installed");

    control::SqliteTrustedReporterKeysV3 keys(trusted_registry);

    control::RelayHealthRegistry health_registry;
    control::RelayHealthIntake intake(health_registry);
    control::HealthReportTimestampFreshnessV2 freshness(
        60000, 5000);

    control::HealthReportCoordinatorV2 coordinator(
        keys, freshness, replay, intake);

    control::SignedHealthReportFieldsV2 fields{};
    fields.reporter_id = "reporter-A";
    fields.reporting_epoch = "epoch-A";
    fields.sequence_number = 1;
    fields.generated_at_unix_ms = 100000;
    fields.report.relay_id = "relay-A";
    fields.report.status = control::RelayHealthStatus::healthy;
    fields.report.round_trip_time =
        std::chrono::milliseconds(15);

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

    const auto steady = std::chrono::steady_clock::now();

    check(
        coordinator.process(
            fields, signature, "reporter-A",
            100000, steady) == R::applied,
        "Durable V3 credential authorizes valid hybrid-signed report");

    check(
        health_registry.size() == 1,
        "Authorized health update recorded");

    check(
        coordinator.process(
            fields, signature, "reporter-A",
            100000, steady +
                std::chrono::seconds(1)) == R::rejected,
        "Duplicate sequence rejected");

    fields.sequence_number = 2;

    if (!sign(signature))
        return 6;

    check(
        coordinator.process(
            fields, signature, "reporter-A",
            150000, steady +
                std::chrono::seconds(2)) == R::rejected,
        "Expired durable credential rejected");

    check(
        coordinator.process(
            fields, signature, "reporter-A",
            100000, steady +
                std::chrono::seconds(2)) == R::applied,
        "Expired rejection did not consume sequence");

    // Negative test: SQLite permits relay-B, but the
    // credential registry permits only relay-A.
    if (authorization.authorize("reporter-A", "relay-B") !=
            persistence::AuthorizationResult::applied)
        return 10;

    fields.report.relay_id = "relay-B";
    fields.sequence_number = 3;

    if (!sign(signature))
        return 11;

    const auto cross_relay_result = coordinator.process(
        fields, signature, "reporter-A",
        100000, steady + std::chrono::seconds(3));

    const bool boundary_bypass =
        cross_relay_result == R::applied;

    check(
        cross_relay_result == R::rejected,
        "Cross-relay credential restriction enforced");

    check(
        !boundary_bypass,
        "No cross-relay credential bypass");

    // Rotate credential to explicitly authorize relay-B.
    // The previously rejected sequence must remain unused.
    auto expanded = credential;
    expanded.version = 2;
    expanded.authorized_relays.insert("relay-B");

    check(
        trusted_registry.install(expanded) ==
            persistence::TrustedReporterStoreResultV3::applied,
        "Explicit relay-B credential authorization installed");

    check(
        coordinator.process(
            fields, signature, "reporter-A",
            100000, steady + std::chrono::seconds(4))
            == R::applied,
        "Previously rejected relay-B sequence accepted after authorization");

    // AEGIS_STEP13C54_BEGIN
    // Rotate both signature algorithms, not merely relay scope.
    crypto::Ed25519KeyPair rotated_ed{};
    crypto::MlDsa65KeyPair rotated_ml{};

    if (!crypto::ed25519_generate_key_pair(rotated_ed) ||
        !crypto::ml_dsa_65_generate_key_pair(rotated_ml))
        return 20;

    auto rotated = expanded;
    rotated.version = 3;
    rotated.public_keys = {
        rotated_ed.public_key,
        rotated_ml.public_key
    };

    check(
        trusted_registry.install(rotated) ==
            persistence::TrustedReporterStoreResultV3::applied,
        "New Ed25519 and ML-DSA-65 keys installed as V3");

    fields.report.relay_id = "relay-A";
    fields.sequence_number = 4;

    // Sign with the retired version-2 private keys.
    if (!sign(signature))
        return 21;

    check(
        coordinator.process(
            fields, signature, "reporter-A",
            100000, steady + std::chrono::seconds(5))
            == R::rejected,
        "Retired hybrid signing keys rejected after rotation");

    auto sign_rotated = [&](crypto::HybridSignature& output) {
        std::vector<std::uint8_t> message;

        return control::encode_health_report_message_v2(
                   fields, message) &&
               crypto::hybrid_sign(
                   rotated_ed.private_key,
                   rotated_ml.private_key,
                   message,
                   output);
    };

    if (!sign_rotated(signature))
        return 22;

    check(
        coordinator.process(
            fields, signature, "reporter-A",
            100000, steady + std::chrono::seconds(6))
            == R::applied,
        "New hybrid signing keys accepted after rotation");

    // Reuse neither the retired key nor a consumed sequence.
    fields.sequence_number = 5;

    if (!sign_rotated(signature))
        return 23;
    // AEGIS_STEP13C54_END

    check(
        trusted_registry.revoke("reporter-A", 110000) ==
            persistence::TrustedReporterStoreResultV3::applied,
        "Reporter identity revoked");

    check(
        coordinator.process(
            fields, signature, "reporter-A",
            100000, steady +
                std::chrono::seconds(3)) == R::rejected,
        "Revoked durable identity rejected");

    check(
        health_registry.size() == 2U,
        "Revoked report did not create another relay record");

    crypto::HybridPublicKeys stale{};
    stale.ed25519.fill(0x7f);
    stale.ml_dsa_65.fill(0x7f);

    check(
        !keys.resolve("reporter-A", "relay-A", 100000, stale) &&
            std::all_of(
                stale.ed25519.begin(),
                stale.ed25519.end(),
                [](std::uint8_t byte) { return byte == 0; }) &&
            std::all_of(
                stale.ml_dsa_65.begin(),
                stale.ml_dsa_65.end(),
                [](std::uint8_t byte) { return byte == 0; }),
        "Revoked durable lookup clears previously populated keys");

    if (sqlite3_close(db) != SQLITE_OK)
        ++failures;

    std::cout
        << "\nChecks: " << checks
        << "\nFailures: " << failures
        << "\nResult: "
        << (failures == 0 ? "PASS" : "FAIL")
        << '\n';

    return failures == 0 ? 0 : 1;
}
