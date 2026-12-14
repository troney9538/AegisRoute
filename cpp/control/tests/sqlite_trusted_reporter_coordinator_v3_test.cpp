#include <aegis/control/extension_grant_issuer_v1.hpp>
#include <aegis/control/service_status_socket.hpp>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <thread>
#include <sys/wait.h>
#include <aegis/control/health_report_coordinator_v3.hpp>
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
#include <memory>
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

    // Leave room for simulated offsets before the issuer samples the live clock.
    const auto steady =
        std::chrono::steady_clock::now() - std::chrono::seconds{5};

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


    {
        using namespace std::chrono_literals;

        control::RouteEvaluationService routes{};
        control::RelayInventorySnapshot inventory{
            1,
            {
                {"relay-A", control::RelayDomain::A, "127.0.0.1", "::1",
                 control::RelayAdministrativeState::enabled, "original"},
                {"relay-B", control::RelayDomain::B, "127.0.0.1", "::1",
                 control::RelayAdministrativeState::enabled, "fixture-B"},
                {"relay-C", control::RelayDomain::C, "127.0.0.1", "::1",
                 control::RelayAdministrativeState::enabled, "fixture-C"},
            },
        };
        if (routes.apply_inventory(inventory, true) !=
            control::InventoryApplyResult::applied)
            return 20;

        const control::RouteCandidate grant_route{{"relay-A", "relay-B", "relay-C"}};
        const control::ExtensionGrantV1 binding{
            "lab-issuer", 73104, control::ExtensionGrantDirection::outbound,
            1, "relay-A", "original", "relay-B", "fixture-B", "::1", 27910, 0
        };
        crypto::Ed25519KeyPair issuer_ed{};
        crypto::MlDsa65KeyPair issuer_ml{};
        if (!crypto::ed25519_generate_key_pair(issuer_ed) ||
            !crypto::ml_dsa_65_generate_key_pair(issuer_ml))
            return 30;

        const crypto::HybridPublicKeys issuer_pin{
            issuer_ed.public_key, issuer_ml.public_key
        };
        std::vector<std::uint8_t> grant_wire{};
        const auto issue = [&] {
            return control::issue_lab_extension_grant_v1(
                routes, grant_route, 0, binding,
                issuer_ed.private_key, issuer_ml.private_key, grant_wire);
        };
        const auto unix_seconds = [] {
            return static_cast<std::uint64_t>(
                std::chrono::duration_cast<std::chrono::seconds>(
                    std::chrono::system_clock::now().time_since_epoch()).count());
        };

        for (std::size_t i = 1; i < inventory.relays.size(); ++i) {
            const auto& relay = inventory.relays[i];
            control::RelayHealthObservation observation{};
            observation.relay_id = relay.relay_id;
            observation.instance_id = relay.instance_id;
            observation.status = control::RelayHealthStatus::healthy;
            observation.observed_at = steady;
            if (!routes.update_health(std::move(observation)))
                return 21;
        }


        // Fork a one-probe server so the child sees the fixture at the
        // exact point in the test at which the request is sent.
        const auto probe_grant_socket = [&](std::uint8_t hop, bool trailing_byte)
            -> std::optional<std::vector<std::uint8_t>> {
            char temporary[] = "/tmp/aegis-grant-test.XXXXXX";
            if (::mkdtemp(temporary) == nullptr)
                return std::nullopt;
            const std::string socket_path = std::string(temporary) + "/policy.sock";
            const pid_t server = ::fork();
            if (server == 0) {
                volatile std::sig_atomic_t running = 1;
                const auto issue_for_socket = [&](
                    const control::RouteCandidate& candidate, std::size_t index,
                    std::vector<std::uint8_t>& wire) {
                    // If dispatch reaches the issuer on either invalid
                    // probe, terminate without returning a reply.
                    if (trailing_byte || hop != 0)
                        ::_exit(42);
                    return control::issue_lab_extension_grant_v1(
                        routes, candidate, index, binding,
                        issuer_ed.private_key, issuer_ml.private_key, wire);
                };
                const bool served = control::serve_status_socket(
                    socket_path, running, &routes, {}, {}, issue_for_socket);
                ::_exit(served ? 0 : 1);
            }

            std::optional<std::vector<std::uint8_t>> response;
            if (server > 0) {
                const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
                if (fd >= 0) {
                    const timeval timeout{2, 0};
                    sockaddr_un address{};
                    address.sun_family = AF_UNIX;
                    std::memcpy(address.sun_path, socket_path.c_str(), socket_path.size() + 1);
                    bool connected = false;
                    if (::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0 &&
                        ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == 0) {
                        for (int attempt = 0; attempt < 100; ++attempt) {
                            if (::connect(fd, reinterpret_cast<const sockaddr*>(&address),
                                          sizeof(address)) == 0) {
                                connected = true;
                                break;
                            }
                            if (errno != ENOENT && errno != ECONNREFUSED)
                                break;
                            std::this_thread::sleep_for(10ms);
                        }
                    }

                    const auto route_wire = control::protocol::encode_request(grant_route.relay_ids);
                    std::vector<std::uint8_t> request{'A','G','G','1',1,1,hop,0};
                    request.insert(request.end(), route_wire.begin(), route_wire.end());
                    if (trailing_byte)
                        request.push_back(0);

                    if (connected && !route_wire.empty() &&
                        ::send(fd, request.data(), request.size(), MSG_NOSIGNAL) ==
                            static_cast<ssize_t>(request.size()) &&
                        ::shutdown(fd, SHUT_WR) == 0) {
                        std::vector<std::uint8_t> reply;
                        std::array<std::uint8_t, 1024> chunk{};
                        while (reply.size() <= 8200) {
                            const auto count = ::recv(fd, chunk.data(), chunk.size(), 0);
                            if (count < 0 && errno == EINTR)
                                continue;
                            if (count <= 0) {
                                if (count == 0)
                                    response = std::move(reply);
                                break;
                            }
                            reply.insert(reply.end(), chunk.begin(), chunk.begin() + count);
                        }
                    }
                    ::close(fd);
                }
                ::kill(server, SIGTERM);
                int status{};
                pid_t waited{};
                do {
                    waited = ::waitpid(server, &status, 0);
                } while (waited < 0 && errno == EINTR);
                if (waited != server || !WIFSIGNALED(status) || WTERMSIG(status) != SIGTERM)
                    response.reset();
            }
            ::unlink(socket_path.c_str());
            ::rmdir(temporary);
            return response;
        };

        const std::vector<std::uint8_t> grant_denied{'A','G','G','R',1,1,0,0};
        check(probe_grant_socket(0, false) == grant_denied,
              "Policy socket denies issuance before relay-A signed health");

        check(!issue() && grant_wire.empty(),
              "Grant issuance denied before relay-A signed health");


        // Keep replay writes in this scenario separate from the V2 checks.
        sqlite3* copy = nullptr;
        const int opened = sqlite3_open(":memory:", &copy);
        const std::unique_ptr<sqlite3, decltype(&sqlite3_close)>
            instance_db(copy, sqlite3_close);
        if (opened != SQLITE_OK)
            return 24;

        sqlite3_backup* snapshot = sqlite3_backup_init(
            instance_db.get(), "main", db, "main");
        if (snapshot == nullptr)
            return 25;
        const int copied = sqlite3_backup_step(snapshot, -1);
        const int finished = sqlite3_backup_finish(snapshot);
        if (copied != SQLITE_DONE || finished != SQLITE_OK)
            return 26;

        persistence::SqliteReplayStateStoreV2 instance_replay(instance_db.get());
        persistence::SqliteTrustedReporterStoreV3 instance_registry(instance_db.get());
        control::SqliteTrustedReporterKeysV3 instance_keys(instance_registry);
        control::HealthReportCoordinatorV3 instance_coordinator{
            instance_keys, freshness, instance_replay, routes};
        control::SignedHealthReportFieldsV3 bound{fields, "original"};
        bound.health.sequence_number = 3;
        const control::RouteCandidate route{{"relay-A", "relay-B", "relay-C"}};

        auto submit = [&](auto now) {
            std::vector<std::uint8_t> bytes{};
            crypto::HybridSignature signed_report{};
            if (!control::encode_health_report_message_v3(bound, bytes) ||
                !crypto::hybrid_sign(ed.private_key, ml.private_key, bytes, signed_report))
                return R::storage_error;
            return instance_coordinator.process(
                bound, signed_report, "reporter-A", 100000, now);
        };

        check(submit(steady + 3s) == R::applied &&
                  routes.evaluate(route, steady + 3s, 30s).approved(),
              "Signed health for the active instance permits the route");

        const auto before_issue = unix_seconds();
        const bool issued = issue();
        const auto after_issue = unix_seconds();
        control::SignedExtensionGrantV1 issued_grant{};
        const bool decoded = issued &&
            control::decode_signed_extension_grant_v1(grant_wire, issued_grant);
        check(decoded && control::verify_extension_grant_binding_v1(
                  issued_grant.grant, issued_grant.signature, issuer_pin,
                  binding, after_issue),
              "Fresh signed health enables a verifiable bound grant");

        const auto socket_reply = probe_grant_socket(0, false);
        const std::array<std::uint8_t, 6> grant_ok{'A','G','G','R',1,0};
        control::SignedExtensionGrantV1 socket_grant{};
        const bool valid_socket_reply = socket_reply && socket_reply->size() > 8 &&
            std::equal(grant_ok.begin(), grant_ok.end(), socket_reply->begin()) &&
            socket_reply->size() - 8 ==
                (static_cast<std::size_t>((*socket_reply)[6]) << 8 | (*socket_reply)[7]) &&
            control::decode_signed_extension_grant_v1(
                std::span{*socket_reply}.subspan(8), socket_grant) &&
            control::verify_extension_grant_binding_v1(
                socket_grant.grant, socket_grant.signature, issuer_pin, binding, unix_seconds());
        check(valid_socket_reply,
              "Policy socket returns a verifiable grant after fresh signed health");
        check(probe_grant_socket(2, false) == grant_denied,
              "Policy socket denies an invalid hop without calling the issuer");
        const auto malformed_reply = probe_grant_socket(0, true);
        check(malformed_reply && malformed_reply->empty(),
              "Policy socket rejects trailing bytes without calling the issuer");

        const auto expiry = issued_grant.grant.expires_at_unix_seconds;
        check(decoded && expiry >= before_issue + 15 && expiry <= after_issue + 15 &&
              !control::verify_extension_grant_binding_v1(
                  issued_grant.grant, issued_grant.signature, issuer_pin,
                  binding, expiry),
              "Issued grant has a 15-second lifetime and rejects at expiry");


        inventory.generation = 2;
        inventory.relays.front().instance_id = "replacement";
        if (routes.apply_inventory(inventory, true) !=
            control::InventoryApplyResult::applied)
            return 22;

        check(!routes.evaluate(route, steady + 4s, 30s).approved(),
              "Replacement cannot inherit the original instance's health");

        bound.health.sequence_number = 4;
        check(submit(steady + 4s) == R::rejected &&
                  !routes.evaluate(route, steady + 4s, 30s).approved(),
              "Valid signature for retired instance leaves route denied");

        bound.relay_instance_id = "replacement";
        check(submit(steady + 5s) == R::applied &&
                  routes.evaluate(route, steady + 5s, 30s).approved(),
              "Replacement health restores route using the unconsumed sequence");
        check(submit(steady + 6s) == R::rejected,
              "Replayed instance-bound report is rejected");
    }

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
