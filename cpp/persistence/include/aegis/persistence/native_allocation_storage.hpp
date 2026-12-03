#pragma once

#include <aegis/persistence/managed_sqlite_connection.hpp>
#include <aegis/persistence/sqlite_allocation_replay_store.hpp>
#include <aegis/persistence/sqlite_storage_policy_config.hpp>

#include <memory>
#include <string_view>

namespace aegis::persistence {

// Owns the validated connection and replay store.
// The replay store must not outlive this object.
class NativeAllocationStorage final {
public:
    NativeAllocationStorage() = default;

    NativeAllocationStorage(
        const NativeAllocationStorage&) = delete;

    NativeAllocationStorage& operator=(
        const NativeAllocationStorage&) = delete;

    [[nodiscard]] SqliteInitializationResult initialize(
        std::string_view database_path,
        const SqliteStoragePolicy& policy)
    {
        if (store_ != nullptr) {
            return SqliteInitializationResult::invalid_lifecycle;
        }

        const auto result = connection_.initialize(
            database_path,
            SqliteOpenPolicy::existing_only,
            policy,
            allocation_schema_version);

        if (result != SqliteInitializationResult::success)
            return result;

        store_ = std::make_unique<SqliteAllocationReplayStore>(
            connection_.get());

        return result;
    }

    [[nodiscard]] SqliteInitializationResult initialize(
        std::string_view database_path,
        const std::filesystem::path& policy_path)
    {
        SqliteStoragePolicy policy{};

        if (load_storage_policy_config(
                policy_path, policy) !=
                    StoragePolicyConfigResult::success) {
            return SqliteInitializationResult::invalid_path;
        }

        return initialize(database_path, policy);
    }

    [[nodiscard]] SqliteAllocationReplayStore*
    get() noexcept
    {
        if (store_ == nullptr || store_->quarantined())
            return nullptr;

        return store_.get();
    }

private:
    ManagedSqliteConnection connection_;
    std::unique_ptr<SqliteAllocationReplayStore> store_;
};

} // namespace aegis::persistence
