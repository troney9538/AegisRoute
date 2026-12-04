#pragma once
#include <aegis/control/native_client_pin.hpp>
#include <aegis/control/native_credential_ipc.hpp>
#include <aegis/control/durable_relay_inventory_v1.hpp>
#include <aegis/control/health_report_stream_v3.hpp>
#include <aegis/control/sqlite_trusted_reporter_keys_v3.hpp>
#include <aegis/control/adaptive_route_allocator.hpp>
#include <aegis/persistence/native_allocation_storage.hpp>
#include <aegis/persistence/managed_sqlite_connection.hpp>
#include <aegis/persistence/sqlite_storage_policy_config.hpp>
#include <iostream>
#include <sstream>

namespace aegis::controller {
class NativeRouteInputs final {
public:
    struct Configuration {
        std::filesystem::path inventory_database, directory_pin, health_database, health_policy;
    };
    [[nodiscard]] bool initialize(const Configuration& c,
            const std::filesystem::path& operational_database) {
        try {
            if (initialized_ || !protected_db(c.inventory_database) || !protected_db(c.health_database) ||
                !c.directory_pin.is_absolute() || !c.health_policy.is_absolute()) return false;
            struct stat operational{}, inventory{}, health{};
            if (::stat(operational_database.c_str(), &operational) != 0 ||
                ::stat(c.inventory_database.c_str(), &inventory) != 0 ||
                ::stat(c.health_database.c_str(), &health) != 0) return false;
            const auto same = [](const auto& a, const auto& b) { return a.st_dev == b.st_dev && a.st_ino == b.st_ino; };
            if (same(operational, inventory) || same(operational, health) || same(inventory, health)) return false;
            pin_path_ = c.directory_pin;
            if (!load_pin(pinned_)) return false;
            sqlite3* raw{};
            const int rc = sqlite3_open_v2(c.inventory_database.c_str(), &raw,
                SQLITE_OPEN_READWRITE | SQLITE_OPEN_NOFOLLOW, nullptr);
            inventory_.reset(raw);
            if (rc != SQLITE_OK || sqlite3_busy_timeout(raw, 3000) != SQLITE_OK ||
                sqlite3_exec(raw, "PRAGMA synchronous=FULL;", nullptr, nullptr, nullptr) != SQLITE_OK)
                return false;
            sqlite3_stmt* statement{};
            if (sqlite3_prepare_v2(raw,
                "SELECT count(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'", -1, &statement, nullptr) != SQLITE_OK)
                return false;
            bool shape = sqlite3_step(statement) == SQLITE_ROW && sqlite3_column_int(statement, 0) == 1;
            sqlite3_finalize(statement);
            if (!shape) return false;
            const auto restored = control::restore_durable_relay_inventory_v1(raw, evaluation_, pinned_);
            if (restored != control::DurableInventoryResult::applied &&
                restored != control::DurableInventoryResult::empty) return false;
            persistence::SqliteStoragePolicy storage{};
            if (persistence::load_storage_policy_config(c.health_policy, storage) !=
                    persistence::StoragePolicyConfigResult::success ||
                health_.initialize(c.health_database.string(), persistence::SqliteOpenPolicy::existing_only,
                    storage, 3) != persistence::SqliteInitializationResult::success) return false;
            reporters_.emplace(health_.get()); keys_.emplace(*reporters_); replay_.emplace(health_.get());
            coordinator_.emplace(*keys_, freshness_, *replay_, evaluation_);
            initialized_ = true;
            std::cout << "Native route inputs initialized; generation=" << evaluation_.inventory_generation()
                      << " health=0; route authorization requires fresh signed health and Policy\n";
            return true;
        } catch (...) { return false; }
    }
    [[nodiscard]] bool serve(int fd) {
        using namespace control;
        using namespace credential_ipc_detail;
        Shutdown shutdown{fd};
        try {
            if (!initialized_ || !stream_peer(fd, 10001)) return false;
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
            std::array<std::uint8_t, 1> type{};
            if (trust::detail::read_exact_v1(fd, type, deadline) != trust::AdminReadResultV1::success) return false;
            std::uint8_t code = 1;
            crypto::HybridPublicKeys current{};
            if (failed_ || !load_pin(current) || !same_native_credential_keys(current, pinned_)) {
                failed_ = true; code = 3;
            } else if (type[0] == 1) {
                std::vector<std::uint8_t> frame;
                if (read_relay_inventory_frame_v1(fd, frame, deadline)) {
                    switch (apply_durable_relay_inventory_v1(inventory_.get(), evaluation_, frame, pinned_)) {
                    case DurableInventoryResult::applied: code = 0; break;
                    case DurableInventoryResult::stale_generation: code = 2; break;
                    case DurableInventoryResult::storage_error: code = 3; failed_ = true; break;
                    default: break;
                    }
                }
            } else if (type[0] == 2) {
                using R = HealthReportCoordinatorResultV2;
                switch (read_signed_health_report_v3(fd, *coordinator_, deadline)) {
                case R::applied: code = 0; break;
                case R::storage_error: code = 3; failed_ = true; break;
                case R::accepted_but_not_applied: code = 4; break;
                case R::rejected: break;
                }
            } else if (type[0] == 3 && require_eof(fd, deadline)) {
                code = 0;
            }
            const auto status = snapshot(code);
            std::cout << "NATIVE_ROUTE_INPUT type=" << unsigned(type[0]) << " " << status << std::flush;
            return send_exact(fd, std::span<const std::uint8_t>{
                reinterpret_cast<const std::uint8_t*>(status.data()), status.size()}, deadline);
        } catch (...) { return false; }
    }
    [[nodiscard]] const control::RouteEvaluationService& evaluation() const { return evaluation_; }
    [[nodiscard]] bool current() {
        crypto::HybridPublicKeys keys{};
        if (!initialized_ || failed_) return false;
        if (!load_pin(keys) || !control::same_native_credential_keys(keys, pinned_)) {
            failed_ = true; return false;
        }
        return evaluation_.inventory_generation() != 0;
    }
private:
    static bool protected_db(const std::filesystem::path& path) {
        if (!path.is_absolute() || std::filesystem::canonical(path) != path) return false;
        struct stat file{}, parent{};
        return ::lstat(path.c_str(), &file) == 0 && S_ISREG(file.st_mode) &&
            file.st_uid == ::geteuid() && file.st_nlink == 1 && (file.st_mode & 07777) == 0600 &&
            ::lstat(path.parent_path().c_str(), &parent) == 0 && S_ISDIR(parent.st_mode) &&
            parent.st_uid == ::geteuid() && (parent.st_mode & 07777) == 0700;
    }
    bool load_pin(crypto::HybridPublicKeys& keys) const {
        std::vector<std::uint8_t> bytes;
        if (!control::read_native_root_file(pin_path_, 1984, bytes) ||
            bytes.size() != keys.ed25519.size() + keys.ml_dsa_65.size()) return false;
        std::copy_n(bytes.begin(), keys.ed25519.size(), keys.ed25519.begin());
        std::copy(bytes.begin() + keys.ed25519.size(), bytes.end(), keys.ml_dsa_65.begin());
        return true;
    }
    std::string snapshot(std::uint8_t code) const {
        control::AdaptiveRouteAllocator allocator;
        const auto eligible = [&](std::size_t hops) {
            return !failed_ && allocator.select(evaluation_, std::chrono::steady_clock::now(),
                std::chrono::seconds(30), hops, {}).has_value();
        };
        std::ostringstream out;
        out << "code=" << unsigned(code) << " generation=" << evaluation_.inventory_generation()
            << " health=" << evaluation_.health().size()
            << " eligible3=" << eligible(3) << " eligible4=" << eligible(4)
            << " credentials_issued=0\n";
        return out.str();
    }
    bool initialized_{false}, failed_{false};
    std::filesystem::path pin_path_;
    crypto::HybridPublicKeys pinned_{};
    std::unique_ptr<sqlite3, decltype(&sqlite3_close)> inventory_{nullptr, sqlite3_close};
    control::RouteEvaluationService evaluation_;
    persistence::ManagedSqliteConnection health_;
    std::optional<persistence::SqliteTrustedReporterStoreV3> reporters_;
    std::optional<control::SqliteTrustedReporterKeysV3> keys_;
    std::optional<persistence::SqliteReplayStateStoreV2> replay_;
    const control::HealthReportTimestampFreshnessV2 freshness_{30000, 5000};
    std::optional<control::HealthReportCoordinatorV3> coordinator_;
};
} // namespace aegis::controller
