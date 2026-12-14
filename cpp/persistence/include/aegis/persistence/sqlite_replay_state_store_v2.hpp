#pragma once

#include <aegis/persistence/replay_state_store.hpp>
#include <cstdint>
#include <string_view>

struct sqlite3;

namespace aegis::persistence {

// Experimental V2-only component.
// Caller owns and exclusively manages the validated V2 connection.
// The legacy V1 ReplayStateStore interface is unchanged.
class SqliteReplayStateStoreV2 final {
public:
    explicit SqliteReplayStateStoreV2(sqlite3* db) noexcept
        : db_(db) {}

    SqliteReplayStateStoreV2(
        const SqliteReplayStateStoreV2&) = delete;
    SqliteReplayStateStoreV2& operator=(
        const SqliteReplayStateStoreV2&) = delete;

    [[nodiscard]]
    ReplayAcceptanceResult accept(
        std::string_view reporter,
        std::string_view relay,
        std::string_view epoch,
        std::uint64_t sequence);

private:
    sqlite3* db_;
    bool quarantined_ = false;
};

} // namespace aegis::persistence
