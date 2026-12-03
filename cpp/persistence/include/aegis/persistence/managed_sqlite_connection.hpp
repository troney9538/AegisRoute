#pragma once

#include <aegis/persistence/sqlite_initialization_result.hpp>
#include <aegis/persistence/sqlite_open_policy.hpp>
#include <aegis/persistence/sqlite_storage_policy.hpp>

#include <string_view>

struct sqlite3;

namespace aegis::persistence {

// Owns one SQLite database connection.
//
// The future implementation must:
// - Enforce the selected opening policy.
// - Validate the approved persistent storage location.
// - Configure and verify required SQLite settings.
// - Verify schema and security-state integrity.
// - Fail closed when initialization cannot be established.
// - Prevent unsafe reuse of quarantined connections.
//
// This declaration does not implement these requirements.
class ManagedSqliteConnection final {
public:
    ManagedSqliteConnection() noexcept = default;

    ~ManagedSqliteConnection() noexcept;

    ManagedSqliteConnection(
        const ManagedSqliteConnection&
    ) = delete;

    ManagedSqliteConnection& operator=(
        const ManagedSqliteConnection&
    ) = delete;

    ManagedSqliteConnection(
        ManagedSqliteConnection&&
    ) = delete;

    ManagedSqliteConnection& operator=(
        ManagedSqliteConnection&&
    ) = delete;

    // A successful open must establish all required invariants.
    // No connection is exposed before validation completes.
    [[nodiscard]]
    bool open(
        std::string_view database_path,
        SqliteOpenPolicy policy,
        const SqliteStoragePolicy& storage_policy
    );

    // Structured initialization entry point.
    //
    // This remains disabled until storage, configuration,
    // schema, and security-state validation are implemented.
    [[nodiscard]]
    SqliteInitializationResult initialize(
        std::string_view database_path,
        SqliteOpenPolicy policy,
        const SqliteStoragePolicy& storage_policy
    );

    // Explicit schema-version selection.
    // Version 1 retains legacy behavior.
    // Version 2 requires the V2 authorization schema.
    // Version 3 additionally requires the exact V3
    // trusted-reporter credential lifecycle schema.
    // allocation_schema_version selects the independent
    // native allocation replay database format.
    [[nodiscard]]
    SqliteInitializationResult initialize(
        std::string_view database_path,
        SqliteOpenPolicy policy,
        const SqliteStoragePolicy& storage_policy,
        int expected_schema_version
    );

    // Returns nullptr unless the connection is validated.
    //
    // Callers must not close, reconfigure, or concurrently use
    // the borrowed SQLite handle.
    [[nodiscard]]
    sqlite3* get() const noexcept;

    // Closes the owned connection.
    //
    // A failed close must not silently discard ownership of
    // a potentially live SQLite handle.
    void close() noexcept;

private:
    sqlite3* database_ = nullptr;
    bool validated_ = false;
};

} // namespace aegis::persistence
