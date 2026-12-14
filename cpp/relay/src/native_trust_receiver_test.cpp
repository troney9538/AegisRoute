#include "native_trust_receiver.hpp"
#include <aegis/control/native_trust_publisher.hpp>

#include <cstdlib>
#include <fstream>
#include <iostream>
#include <stdexcept>

namespace fs = std::filesystem;
using namespace aegis;

int main()
{
    unsigned passed = 0;
    unsigned failed = 0;

    const auto check = [&](bool ok, const char* label) {
        std::cout << (ok ? "PASS: " : "FAIL: ")
                  << label << '\n';

        if (ok)
            ++passed;
        else
            ++failed;

        return ok;
    };

    const auto now = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now()
                .time_since_epoch()).count());

    crypto::Ed25519KeyPair authority_ed{};
    crypto::MlDsa65KeyPair authority_pq{};
    crypto::Ed25519KeyPair peer_ed{};
    crypto::MlDsa65KeyPair peer_pq{};

    if (!check(
        crypto::ed25519_generate_key_pair(authority_ed) &&
        crypto::ml_dsa_65_generate_key_pair(authority_pq) &&
        crypto::ed25519_generate_key_pair(peer_ed) &&
        crypto::ml_dsa_65_generate_key_pair(peer_pq),
        "Independent authority and initiator credentials"))
        return EXIT_FAILURE;

    crypto::HybridPublicKeys authority{};
    authority.ed25519 = authority_ed.public_key;
    authority.ml_dsa_65 = authority_pq.public_key;

    crypto::HybridPublicKeys peer{};
    peer.ed25519 = peer_ed.public_key;
    peer.ml_dsa_65 = peer_pq.public_key;

    char pattern[] = "/tmp/aegis-trust-delivery.XXXXXX";
    const char* directory = ::mkdtemp(pattern);

    if (!directory)
        return EXIT_FAILURE;

    struct Cleanup {
        fs::path path;
        ~Cleanup()
        {
            std::error_code error;
            fs::remove_all(path, error);
        }
    } cleanup{directory};

    const fs::path path = cleanup.path / "snapshot";
    const fs::path temporary = cleanup.path / "snapshot.new";

    const auto publish =
        [&](const std::vector<std::uint8_t>& bytes) {
            std::ofstream file(
                temporary,
                std::ios::binary | std::ios::trunc);

            if (!file)
                return false;

            file.write(
                reinterpret_cast<const char*>(bytes.data()),
                static_cast<std::streamsize>(bytes.size()));

            file.close();

            if (!file ||
                ::chmod(temporary.c_str(), 0600) != 0)
                return false;

            std::error_code error;
            fs::rename(temporary, path, error);

            return !error;
        };

    control::SignedNativeTrustSnapshot snapshot{};

    snapshot.sequence = 1;
    snapshot.issued_at = now;
    snapshot.expires_at = now + 60;

    snapshot.trust.issuer_key_id = "test-issuer";
    snapshot.trust.relay_id = "test-relay";
    snapshot.trust.relay_instance_id = "test-instance";
    snapshot.trust.inventory_generation = 1;
    snapshot.trust.allocation_issuer_keys = authority;
    snapshot.trust.grant_issuer_keys = authority;

    control::NativeInitiatorCredential credential{};

    credential.identity = "test-initiator";
    credential.keys = peer;
    credential.inventory_generation = 1;
    credential.expires_at = now + 60;
    credential.revoked = false;
    credential.circuit_initiation_allowed = true;

    snapshot.credentials.emplace(
        credential.identity, credential);

    const auto encode =
        [&](control::SignedNativeTrustSnapshot& value,
            std::vector<std::uint8_t>& wire) {
            return control::sign_native_trust_snapshot(
                value,
                authority_ed.private_key,
                authority_pq.private_key) &&
                control::encode_native_trust_wire(
                    value, wire);
        };


    const auto database_path =
        cleanup.path / "trust-replay.db";

    struct Database {
        sqlite3* handle{};
        ~Database()
        {
            if (handle)
                sqlite3_close(handle);
        }
    } database;

    if (!check(
        sqlite3_open(
            database_path.c_str(),
            &database.handle) == SQLITE_OK,
        "Dedicated test replay database opened"))
        return EXIT_FAILURE;

    constexpr auto schema =
        "PRAGMA journal_mode=WAL;"
        "PRAGMA synchronous=FULL;"
        "CREATE TABLE native_trust_sequence("
        "id INTEGER PRIMARY KEY CHECK(id=1),"
        "sequence BLOB NOT NULL"
        " CHECK(typeof(sequence)='blob'"
        " AND length(sequence)=8));";

    if (!check(
        sqlite3_exec(
            database.handle,
            schema,
            nullptr, nullptr, nullptr) == SQLITE_OK,
        "Dedicated persistent sequence schema created"))
        return EXIT_FAILURE;

    relay::NativeTrustReplay replay{database.handle};

    relay::NativeTrustReceiver receiver{
        authority,
        "test-relay",
        "test-instance",
        1,
        path,
        replay};

    check(
        !receiver.refresh(now),
        "Missing snapshot fails closed");

    std::vector<std::uint8_t> original{};

    if (!check(
        encode(snapshot, original) &&
        publish(original),
        "Signed snapshot atomically delivered"))
        return EXIT_FAILURE;

    check(
        receiver.refresh(now),
        "Delivered snapshot authenticated");

    check(
        receiver.resolve("test-initiator").has_value(),
        "Receiver resolves authorized initiator");

    check(
        !receiver.resolve("unknown-initiator"),
        "Unknown initiator rejected");

    check(
        receiver.refresh(now),
        "Repeated polling accepts unchanged snapshot");

    relay::NativeTrustReceiver wrong_instance{
        authority,
        "test-relay",
        "different-instance",
        1,
        path,
        replay};

    check(
        !wrong_instance.refresh(now),
        "Wrong relay instance rejected");

    snapshot.sequence = 2;
    snapshot.credentials.at(
        "test-initiator").revoked = true;

    std::vector<std::uint8_t> revoked{};

    if (!check(
        encode(snapshot, revoked) &&
        publish(revoked),
        "Signed revocation atomically delivered"))
        return EXIT_FAILURE;

    check(
        receiver.refresh(now),
        "Receiver authenticates revocation");

    check(
        !receiver.resolve("test-initiator"),
        "Revoked initiator cannot establish admission");

    check(
        publish(original) &&
        !receiver.refresh(now),
        "Older signed snapshot rejected");

    check(
        !receiver.resolve("test-initiator"),
        "Replay cannot restore revoked credential");

    snapshot.sequence = 3;
    snapshot.credentials.at(
        "test-initiator").revoked = false;

    std::vector<std::uint8_t> renewed{};

    if (!check(
        encode(snapshot, renewed) &&
        publish(renewed),
        "Newer authorized snapshot delivered"))
        return EXIT_FAILURE;

    check(
        receiver.resolve("test-initiator").has_value(),
        "Newer authorization restores permitted access");

    check(
        ::chmod(path.c_str(), 0666) == 0 &&
        !receiver.refresh(now),
        "Unsafe writable snapshot rejected");

    check(
        ::chmod(path.c_str(), 0600) == 0 &&
        !receiver.refresh(now),
        "Invalidated snapshot cannot be silently restored");

    snapshot.sequence = 4;

    std::vector<std::uint8_t> valid{};

    if (!check(
        encode(snapshot, valid) &&
        publish(valid),
        "Fresh signed snapshot delivered after invalidation"))
        return EXIT_FAILURE;

    check(
        receiver.refresh(now),
        "Fresh sequence restores receiver availability");

    auto corrupted = valid;
    corrupted.back() ^= 1;

    check(
        publish(corrupted) &&
        !receiver.refresh(now),
        "Corrupted snapshot signature rejected");

    check(
        !receiver.resolve("test-initiator"),
        "Corrupted snapshot cannot authorize admission");

    fs::remove(path);
    fs::create_symlink("/dev/null", path);

    check(
        !receiver.refresh(now),
        "Symbolic-link snapshot rejected");

    fs::remove(path);

    check(
        publish(valid) &&
        !receiver.refresh(now + 60),
        "Expired snapshot rejected");


    Database reopened;

    if (!check(
        sqlite3_open_v2(
            database_path.c_str(),
            &reopened.handle,
            SQLITE_OPEN_READWRITE,
            nullptr) == SQLITE_OK,
        "Persistent replay database reopened"))
        return EXIT_FAILURE;

    relay::NativeTrustReplay reopened_replay{
        reopened.handle};

    relay::NativeTrustReceiver restarted{
        authority,
        "test-relay",
        "test-instance",
        1,
        path,
        reopened_replay};

    check(
        publish(original) &&
        !restarted.refresh(now),
        "Old authorization rejected by reconstructed receiver");

    check(
        publish(valid) &&
        !restarted.refresh(now),
        "Previously consumed sequence rejected after reopen");

    snapshot.sequence = 5;

    std::vector<std::uint8_t> fresh{};

    check(
        encode(snapshot, fresh) &&
        publish(fresh) &&
        restarted.refresh(now),
        "Fresh signed sequence accepted after reopen");

    check(
        restarted.resolve("test-initiator").has_value(),
        "Fresh authorization available after reopen");

    check(
        !replay.consume(5),
        "Second connection cannot reuse consumed sequence");

    check(
        !replay.consume(0),
        "Zero sequence rejected");

    check(
        replay.consume(UINT64_MAX),
        "Complete unsigned sequence range supported");

    check(
        !reopened_replay.consume(UINT64_MAX),
        "Maximum sequence cannot be replayed");

    relay::NativeTrustReplay missing{nullptr};

    check(
        !missing.consume(1),
        "Missing persistent storage fails closed");


    const auto publisher_path =
        cleanup.path / "published-trust";

    control::NativeTrustPublisher publisher{
        authority,
        "test-relay",
        "test-instance",
        1,
        publisher_path};

    Database publisher_database;

    if (!check(
        sqlite3_open(
            (cleanup.path / "publisher-test.db").c_str(),
            &publisher_database.handle) == SQLITE_OK,
        "Publisher integration database opened"))
        return EXIT_FAILURE;

    if (!check(
        sqlite3_exec(
            publisher_database.handle,
            schema,
            nullptr, nullptr, nullptr) == SQLITE_OK,
        "Publisher integration replay schema created"))
        return EXIT_FAILURE;

    relay::NativeTrustReplay publisher_replay{
        publisher_database.handle};

    relay::NativeTrustReceiver published_receiver{
        authority,
        "test-relay",
        "test-instance",
        1,
        publisher_path,
        publisher_replay};

    snapshot.sequence = 10;
    snapshot.credentials.at(
        "test-initiator").revoked = false;

    std::vector<std::uint8_t> publisher_wire{};

    if (!check(
        encode(snapshot, publisher_wire),
        "Publisher receives authenticated snapshot"))
        return EXIT_FAILURE;

    check(
        publisher.publish(snapshot, now),
        "Publisher durably replaces snapshot");

    check(
        published_receiver.refresh(now),
        "Receiver authenticates published snapshot");

    check(
        published_receiver.resolve(
            "test-initiator").has_value(),
        "Published credential authorizes initiator");

    check(
        !publisher.publish(snapshot, now),
        "Publisher rejects duplicate sequence");

    struct stat published_info{};

    check(
        ::stat(
            publisher_path.c_str(),
            &published_info) == 0 &&
        (published_info.st_mode & 0777) == 0600,
        "Published snapshot has protected permissions");

    auto altered = snapshot;
    altered.sequence = 11;

    check(
        !publisher.publish(altered, now),
        "Publisher rejects modified unsigned sequence");

    check(
        published_receiver.resolve(
            "test-initiator").has_value(),
        "Rejected publication preserves valid snapshot");

    snapshot.sequence = 11;
    snapshot.credentials.at(
        "test-initiator").revoked = true;

    check(
        encode(snapshot, publisher_wire) &&
        publisher.publish(snapshot, now),
        "Publisher durably delivers signed revocation");

    check(
        published_receiver.refresh(now),
        "Receiver authenticates published revocation");

    check(
        !published_receiver.resolve("test-initiator"),
        "Published revocation prevents admission");

    check(
        !publisher.publish(snapshot, now + 60),
        "Expired publication rejected");

    check(
        !publisher.quarantined(),
        "Normal publication does not quarantine publisher");


    // Boundary receiver integration validation.
    {
        using Family =
            control::NativeBoundaryAddressFamily;

        using Direction =
            control::ExtensionGrantDirection;

        control::NativeBoundaryCredential edge{};

        edge.boundary = control::NativeBoundary::edge;
        edge.identity = "test-edge";
        edge.instance_id = "test-edge-instance";
        edge.address = "192.0.2.40";
        edge.port = 7000;
        edge.alternate_address = "2001:db8::40";
        edge.alternate_port = 7000;
        edge.inventory_generation = 1;
        edge.expires_at = snapshot.expires_at;
        edge.revoked = false;

        auto exit = edge;

        exit.boundary = control::NativeBoundary::exit;
        exit.identity = "test-exit";
        exit.instance_id = "test-exit-instance";
        exit.address = "192.0.2.50";
        exit.alternate_address = "2001:db8::50";

        check(
            !published_receiver.resolve_boundary(
                Direction::outbound, Family::ipv4),
            "Missing Exit credential fails closed");

        check(
            !published_receiver.resolve_boundary(
                Direction::return_path, Family::ipv6),
            "Missing Edge credential fails closed");

        snapshot.sequence = 12;

        snapshot.boundaries.insert_or_assign(
            control::NativeBoundary::edge, edge);

        snapshot.boundaries.insert_or_assign(
            control::NativeBoundary::exit, exit);

        check(
            encode(snapshot, publisher_wire) &&
            publisher.publish(snapshot, now),
            "Dual-stack boundaries published securely");

        const auto matches =
            [&](Direction direction,
                Family family,
                const auto& expected,
                bool alternate) {
                const auto resolved =
                    published_receiver.resolve_boundary(
                        direction, family);

                return resolved &&
                    resolved->boundary ==
                        expected.boundary &&
                    resolved->boundary_id ==
                        expected.identity &&
                    resolved->boundary_instance_id ==
                        expected.instance_id &&
                    resolved->boundary_address ==
                        (alternate
                            ? expected.alternate_address
                            : expected.address) &&
                    resolved->boundary_port ==
                        (alternate
                            ? expected.alternate_port
                            : expected.port);
            };

        check(
            matches(Direction::outbound,
                    Family::ipv4, exit, false),
            "Receiver authenticates Exit IPv4");

        check(
            matches(Direction::outbound,
                    Family::ipv6, exit, true),
            "Receiver authenticates Exit IPv6");

        check(
            matches(Direction::return_path,
                    Family::ipv4, edge, false),
            "Receiver authenticates Edge IPv4");

        check(
            matches(Direction::return_path,
                    Family::ipv6, edge, true),
            "Receiver authenticates Edge IPv6");

        check(
            !published_receiver.resolve_boundary(
                Direction::outbound,
                static_cast<Family>(255)),
            "Receiver rejects unknown address family");

        const auto previous = snapshot;

        auto tampered = snapshot;
        ++tampered.sequence;

        tampered.boundaries.at(
            control::NativeBoundary::exit)
                .alternate_address = "2001:db8::99";

        check(
            !publisher.publish(tampered, now),
            "Publisher rejects unsigned endpoint change");

        check(
            matches(Direction::outbound,
                    Family::ipv6, exit, true),
            "Rejected update preserves authenticated endpoint");

        ++snapshot.sequence;

        snapshot.boundaries.at(
            control::NativeBoundary::exit).revoked = true;

        check(
            encode(snapshot, publisher_wire) &&
            publisher.publish(snapshot, now),
            "Signed Exit revocation delivered");

        check(
            !published_receiver.resolve_boundary(
                Direction::outbound, Family::ipv4) &&
            !published_receiver.resolve_boundary(
                Direction::outbound, Family::ipv6),
            "Receiver enforces dual-stack Exit revocation");

        check(
            matches(Direction::return_path,
                    Family::ipv4, edge, false) &&
            matches(Direction::return_path,
                    Family::ipv6, edge, true),
            "Exit revocation preserves independent Edge");

        check(
            !publisher.publish(previous, now),
            "Publisher rejects pre-revocation snapshot");

        check(
            !published_receiver.resolve_boundary(
                Direction::outbound, Family::ipv6),
            "Rollback cannot restore revoked Exit");

        ++snapshot.sequence;

        snapshot.boundaries.erase(
            control::NativeBoundary::edge);

        check(
            encode(snapshot, publisher_wire) &&
            publisher.publish(snapshot, now),
            "Signed Edge removal delivered");

        check(
            !published_receiver.resolve_boundary(
                Direction::return_path, Family::ipv4) &&
            !published_receiver.resolve_boundary(
                Direction::return_path, Family::ipv6),
            "Receiver rejects removed Edge endpoints");

        check(
            !published_receiver.resolve("test-initiator"),
            "Boundary updates preserve initiator revocation");

        check(
            !publisher.quarantined(),
            "Boundary updates preserve publisher availability");
    }

    std::cout << "\nPassed: " << passed
              << "\nFailed: " << failed << '\n';

    return failed == 0
        ? EXIT_SUCCESS
        : EXIT_FAILURE;
}
