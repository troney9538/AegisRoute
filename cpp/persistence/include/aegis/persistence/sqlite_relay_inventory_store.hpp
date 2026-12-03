#pragma once

#include <sqlite3.h>

#include <array>
#include <cstdint>
#include <memory>
#include <span>
#include <utility>
#include <vector>

namespace aegis::persistence {

inline constexpr char relay_inventory_schema[] = R"SQL(
CREATE TABLE relay_inventory (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    generation BLOB NOT NULL CHECK (
        typeof(generation) = 'blob' AND length(generation) = 8
    ),
    frame BLOB NOT NULL CHECK (typeof(frame) = 'blob' AND length(frame) > 0)
);
)SQL";

enum class RelayInventoryWriteResult {
    stored,
    stale_generation,
    storage_error
};

[[nodiscard]] inline RelayInventoryWriteResult store_relay_inventory(
    sqlite3* db,
    std::uint64_t generation,
    std::span<const std::uint8_t> frame)
{
    using Result = RelayInventoryWriteResult;
    if (db == nullptr || generation == 0 || frame.empty() ||
        sqlite3_get_autocommit(db) == 0)
        return Result::storage_error;

    std::array<std::uint8_t, 8> generation_bytes{};
    for (auto it = generation_bytes.rbegin(); it != generation_bytes.rend(); ++it) {
        *it = static_cast<std::uint8_t>(generation);
        generation >>= 8;
    }

    constexpr char sql[] = R"SQL(
INSERT INTO relay_inventory (singleton, generation, frame)
VALUES (1, ?1, ?2)
ON CONFLICT (singleton) DO UPDATE SET
    generation = excluded.generation,
    frame = excluded.frame
WHERE excluded.generation > relay_inventory.generation;
)SQL";

    sqlite3_stmt* raw = nullptr;
    const int prepared = sqlite3_prepare_v2(db, sql, -1, &raw, nullptr);
    const std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)>
        statement(raw, sqlite3_finalize);
    if (prepared != SQLITE_OK ||
        sqlite3_bind_blob(raw, 1, generation_bytes.data(),
                          generation_bytes.size(), SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_blob64(raw, 2, frame.data(), frame.size(),
                            SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_step(raw) != SQLITE_DONE)
        return Result::storage_error;

    return sqlite3_changes(db) == 1 ? Result::stored : Result::stale_generation;
}

enum class RelayInventoryReadResult {
    loaded,
    empty,
    storage_error
};

struct StoredRelayInventory {
    std::uint64_t generation{};
    std::vector<std::uint8_t> frame{};
};

[[nodiscard]] inline RelayInventoryReadResult load_relay_inventory(
    sqlite3* db, std::size_t maximum_frame_bytes, StoredRelayInventory& output)
{
    using Result = RelayInventoryReadResult;
    if (db == nullptr || maximum_frame_bytes == 0)
        return Result::storage_error;

    constexpr char sql[] =
        "SELECT generation, frame FROM relay_inventory WHERE singleton = 1";
    sqlite3_stmt* raw = nullptr;
    const int prepared = sqlite3_prepare_v2(db, sql, -1, &raw, nullptr);
    const std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)>
        statement(raw, sqlite3_finalize);
    if (prepared != SQLITE_OK)
        return Result::storage_error;

    const int result = sqlite3_step(raw);
    if (result == SQLITE_DONE)
        return Result::empty;
    if (result != SQLITE_ROW ||
        sqlite3_column_type(raw, 0) != SQLITE_BLOB ||
        sqlite3_column_type(raw, 1) != SQLITE_BLOB ||
        sqlite3_column_bytes(raw, 0) != 8)
        return Result::storage_error;

    const int frame_size = sqlite3_column_bytes(raw, 1);
    if (frame_size <= 0 ||
        static_cast<std::size_t>(frame_size) > maximum_frame_bytes)
        return Result::storage_error;

    const auto* generation =
        static_cast<const std::uint8_t*>(sqlite3_column_blob(raw, 0));
    const auto* frame =
        static_cast<const std::uint8_t*>(sqlite3_column_blob(raw, 1));
    if (generation == nullptr || frame == nullptr)
        return Result::storage_error;

    StoredRelayInventory candidate{};
    for (const auto byte : std::span{generation, 8U})
        candidate.generation = (candidate.generation << 8U) | byte;
    if (candidate.generation == 0)
        return Result::storage_error;

    candidate.frame.assign(frame, frame + frame_size);
    if (sqlite3_step(raw) != SQLITE_DONE)
        return Result::storage_error;

    output = std::move(candidate);
    return Result::loaded;
}

} // namespace aegis::persistence
