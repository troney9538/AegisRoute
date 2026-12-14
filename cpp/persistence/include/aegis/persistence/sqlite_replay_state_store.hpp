#pragma once

#include <aegis/persistence/replay_state_store.hpp>

#include <cstdint>
#include <string_view>

struct sqlite3;

namespace aegis::persistence {

// SQLite-backed implementation of ReplayStateStore.
//
// This class does not own the supplied SQLite connection.
//
// The caller must ensure:
//
// 1. The connection remains valid for the store's lifetime.
//
// 2. Database initialization and schema verification have
//    completed successfully.
//
// 3. Required SQLite durability settings are verified.
//
// 4. The database is backed by approved persistent storage.
//
// 5. The caller provides exclusive access to the connection
//    throughout each accept() operation. Sharing this store or
//    connection concurrently without external synchronization
//    is unsupported.
//
// 6. A quarantined store must not be bypassed by constructing
//    another store on the same connection. Recovery requires
//    a separately validated connection lifecycle.
//
// 7. Missing or invalid persistent state is not silently
//    replaced with an empty replay database.
//
// Reporter authorization and epoch authorization remain
// separate responsibilities until integrated transactionally.
//
// This is an experimental storage component, not a complete
// production security-state subsystem.
class SqliteReplayStateStore final : public ReplayStateStore {
public:
    explicit SqliteReplayStateStore(sqlite3* database) noexcept;

    SqliteReplayStateStore(const SqliteReplayStateStore&) = delete;

    SqliteReplayStateStore& operator=(
        const SqliteReplayStateStore&
    ) = delete;

    // The borrowed connection and its quarantine state must
    // remain bound to this store instance.
    SqliteReplayStateStore(SqliteReplayStateStore&&) = delete;

    SqliteReplayStateStore& operator=(
        SqliteReplayStateStore&&
    ) = delete;

    [[nodiscard]]
    ReplayAcceptanceResult accept(
        std::string_view reporter_id,
        std::string_view reporting_epoch,
        std::uint64_t sequence_number
    ) override;

private:
    // A failed transaction cleanup can leave connection state
    // uncertain. Once quarantined, this store must fail closed
    // rather than attempting another replay-state transaction.
    //
    // Connection ownership and external synchronization remain
    // the caller's responsibility.
    sqlite3* database_;
    bool connection_quarantined_ = false;
};

} // namespace aegis::persistence
