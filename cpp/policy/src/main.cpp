#include <aegis/common/version.hpp>
#include <aegis/control/service_status_socket.hpp>
#include <aegis/control/service_identity.hpp>

#include <aegis/control/durable_relay_inventory_v1.hpp>
#include <aegis/control/relay_inventory_stream_v1.hpp>
#include <aegis/control/health_report_stream_v3.hpp>
#include <aegis/control/sqlite_trusted_reporter_keys_v3.hpp>
#include <aegis/control/native_remote_channel.hpp>
#include <aegis/persistence/managed_sqlite_connection.hpp>
#include <aegis/persistence/sqlite_storage_policy_config.hpp>

#include <optional>

#include <csignal>
#include <filesystem>
#include <fstream>
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <unistd.h>

namespace {

volatile std::sig_atomic_t running = 1;

void handle_signal(int)
{
    running = 0;
}

} // namespace

int main()
{
    using aegis::control::ServiceRole;
    using aegis::control::find_service;

    constexpr auto role = ServiceRole::policy;

    const auto* identity = find_service(role);

    if (identity == nullptr) {
        std::cerr
            << "Policy identity unavailable\n";

        return EXIT_FAILURE;
    }

    std::cout
        << aegis::common::project_name
        << " "
        << aegis::common::project_version
        << '\n'
        << "Service: "
        << identity->name
        << '\n'
        << "Management IPv4: "
        << identity->ipv4_address
        << '\n'
        << "Management IPv6: "
        << identity->ipv6_address
        << '\n'
        << "Status: running\n";

    std::signal(SIGTERM, handle_signal);
    std::signal(SIGINT, handle_signal);

    const char* socket_path = std::getenv("AEGIS_POLICY_SOCKET");
    if (socket_path == nullptr || socket_path[0] == '\0') {
        std::cerr << "AEGIS_POLICY_SOCKET required\n";
        return EXIT_FAILURE;
    }

    aegis::control::RouteEvaluationService route_service{};

    using namespace aegis::control;
    const char* database_path = std::getenv("AEGIS_POLICY_INVENTORY_DATABASE");
    const char* pin_path = std::getenv("AEGIS_POLICY_DIRECTORY_PIN");
    std::unique_ptr<sqlite3, decltype(&sqlite3_close)> database(nullptr, sqlite3_close);
    aegis::crypto::HybridPublicKeys pinned{};
    std::function<std::uint8_t(int)> receive_inventory{};

    if (database_path != nullptr || pin_path != nullptr) {
        if (database_path == nullptr || pin_path == nullptr ||
            database_path[0] != '/' || pin_path[0] != '/') {
            std::cerr << "Policy inventory requires absolute database and pin paths\n";
            return EXIT_FAILURE;
        }

        std::ifstream pin(pin_path, std::ios::binary);
        char extra{};
        if (!pin.read(reinterpret_cast<char*>(pinned.ed25519.data()), pinned.ed25519.size()) ||
            !pin.read(reinterpret_cast<char*>(pinned.ml_dsa_65.data()), pinned.ml_dsa_65.size()) ||
            pin.get(extra) || !pin.eof() || pin.bad()) {
            std::cerr << "Could not load Directory public key pin\n";
            return EXIT_FAILURE;
        }

        sqlite3* raw = nullptr;
        const int opened = sqlite3_open_v2(
            database_path, &raw, SQLITE_OPEN_READWRITE | SQLITE_OPEN_NOFOLLOW, nullptr);
        database.reset(raw);
        if (opened != SQLITE_OK ||
            sqlite3_exec(raw, "PRAGMA synchronous=FULL;", nullptr, nullptr, nullptr)
                != SQLITE_OK) {
            std::cerr << "Could not open Policy inventory database\n";
            return EXIT_FAILURE;
        }

        const auto restored = restore_durable_relay_inventory_v1(
            database.get(), route_service, pinned);
        if (restored != DurableInventoryResult::applied &&
            restored != DurableInventoryResult::empty) {
            std::cerr << "Could not verify saved Policy inventory\n";
            return EXIT_FAILURE;
        }

        std::cout << "Policy inventory generation: "
                  << route_service.inventory_generation() << '\n';
        receive_inventory = [&](int fd) -> std::uint8_t {
            std::vector<std::uint8_t> frame{};
            if (!read_relay_inventory_frame_v1(
                    fd, frame, std::chrono::steady_clock::now() + std::chrono::seconds(3)))
                return 1;

            switch (apply_durable_relay_inventory_v1(
                        database.get(), route_service, frame, pinned)) {
            case DurableInventoryResult::applied:
                return 0;
            case DurableInventoryResult::stale_generation:
                return 2;
            case DurableInventoryResult::storage_error:
                return 3;
            default:
                return 1;
            }
        };
    }

    namespace persistence = aegis::persistence;
    const char* health_path = std::getenv("AEGIS_POLICY_HEALTH_DATABASE");
    const char* health_policy_path = std::getenv("AEGIS_POLICY_HEALTH_STORAGE_POLICY");
    persistence::ManagedSqliteConnection health_db{};
    std::optional<persistence::SqliteTrustedReporterStoreV3> reporter_store;
    std::optional<SqliteTrustedReporterKeysV3> reporter_keys;
    std::optional<persistence::SqliteReplayStateStoreV2> replay;
    const HealthReportTimestampFreshnessV2 freshness{30000, 5000};
    std::optional<HealthReportCoordinatorV3> health_coordinator;
    std::function<std::uint8_t(int)> receive_health{};

    if (health_path != nullptr || health_policy_path != nullptr) {
        if (!receive_inventory || health_path == nullptr ||
            health_policy_path == nullptr || health_path[0] != '/' ||
            health_policy_path[0] != '/') {
            std::cerr << "Policy health requires inventory and absolute storage paths\n";
            return EXIT_FAILURE;
        }

        persistence::SqliteStoragePolicy storage{};
        if (persistence::load_storage_policy_config(health_policy_path, storage) !=
                persistence::StoragePolicyConfigResult::success ||
            health_db.initialize(health_path, persistence::SqliteOpenPolicy::existing_only,
                                 storage, 3) !=
                persistence::SqliteInitializationResult::success) {
            std::cerr << "Could not validate Policy health storage\n";
            return EXIT_FAILURE;
        }

        reporter_store.emplace(health_db.get());
        reporter_keys.emplace(*reporter_store);
        replay.emplace(health_db.get());
        health_coordinator.emplace(*reporter_keys, freshness, *replay, route_service);
        receive_health = [&](int fd) -> std::uint8_t {
            using Result = HealthReportCoordinatorResultV2;
            const auto result = read_signed_health_report_v3(
                fd, *health_coordinator,
                std::chrono::steady_clock::now() + std::chrono::seconds(3));
            switch (result) {
            case Result::applied: return 0;
            case Result::rejected: return 1;
            case Result::storage_error: return 3;
            case Result::accepted_but_not_applied: return 4;
            }
            return 1;
        };
    }

    std::function<std::optional<ReserveAuthorizationWindow>()> read_reserve_window;
    if (const char* raw = std::getenv("AEGIS_POLICY_RESERVE_WINDOW"); raw != nullptr) {
        const std::filesystem::path path(raw);
        if (!path.is_absolute() || path.lexically_normal() != path) {
            std::cerr << "Policy reserve window requires an absolute canonical path\n";
            return EXIT_FAILURE;
        }
        read_reserve_window = [path]() -> std::optional<ReserveAuthorizationWindow> {
            try {
                const auto data = remote::root_file(path, 256);
                return parse_reserve_authorization({
                    reinterpret_cast<const char*>(data.data()), data.size()});
            } catch (const std::runtime_error&) {
                return std::nullopt;
            }
        };
    }
    if (!serve_status_socket(socket_path, running, &route_service, receive_inventory,
                             receive_health, {}, read_reserve_window))
        return EXIT_FAILURE;

    std::cout << "Service stopped\n";

    return EXIT_SUCCESS;
}
