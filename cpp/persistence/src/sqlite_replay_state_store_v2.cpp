#include <aegis/persistence/sqlite_replay_state_store_v2.hpp>
#include <aegis/persistence/replay_sequence_codec.hpp>

#include <sqlite3.h>

#include <cstdint>
#include <limits>
#include <span>
#include <string_view>

namespace aegis::persistence {
namespace {

bool valid_id(std::string_view value) noexcept {
    return !value.empty() &&
        value.find('\0') == std::string_view::npos &&
        value.size() <=
            static_cast<std::size_t>(
                std::numeric_limits<int>::max());
}

bool bind_id(sqlite3_stmt* s, int i, std::string_view v) {
    return sqlite3_bind_text(
        s, i, v.data(), static_cast<int>(v.size()),
        SQLITE_TRANSIENT) == SQLITE_OK;
}

bool execute(sqlite3* db, const char* sql) {
    return sqlite3_exec(db, sql, nullptr, nullptr, nullptr)
        == SQLITE_OK;
}

class Statement {
public:
    Statement(sqlite3* db, const char* sql) {
        if (sqlite3_prepare_v2(db, sql, -1, &s_, nullptr)
            != SQLITE_OK) {
            s_ = nullptr;
        }
    }

    ~Statement() {
        if (s_) sqlite3_finalize(s_);
    }

    Statement(const Statement&) = delete;
    Statement& operator=(const Statement&) = delete;

    sqlite3_stmt* get() const { return s_; }

private:
    sqlite3_stmt* s_ = nullptr;
};

enum class Check { allowed, denied, error };

Check authorization(
    sqlite3* db,
    std::string_view reporter,
    std::string_view relay,
    std::string_view epoch)
{
    Statement s(
        db,
        "SELECT "
        "EXISTS(SELECT 1 FROM health_report_relay_authorization "
        "WHERE reporter_id=?1 AND relay_id=?2), "
        "EXISTS(SELECT 1 FROM health_report_epoch_history "
        "WHERE reporter_id=?1 AND reporting_epoch=?3 "
        "AND revoked_at_unix_ms IS NULL);");

    if (!s.get() ||
        !bind_id(s.get(), 1, reporter) ||
        !bind_id(s.get(), 2, relay) ||
        !bind_id(s.get(), 3, epoch)) {
        return Check::error;
    }

    if (sqlite3_step(s.get()) != SQLITE_ROW) {
        return Check::error;
    }

    const bool authorized =
        sqlite3_column_int(s.get(), 0) == 1;
    const bool active =
        sqlite3_column_int(s.get(), 1) == 1;

    return authorized && active
        ? Check::allowed : Check::denied;
}

Check replay_check(
    sqlite3* db,
    std::string_view reporter,
    std::string_view epoch,
    std::uint64_t sequence)
{
    Statement s(
        db,
        "SELECT highest_sequence "
        "FROM health_report_replay_state "
        "WHERE reporter_id=?1 AND reporting_epoch=?2;");

    if (!s.get() ||
        !bind_id(s.get(), 1, reporter) ||
        !bind_id(s.get(), 2, epoch)) {
        return Check::error;
    }

    const int rc = sqlite3_step(s.get());

    if (rc == SQLITE_DONE) return Check::allowed;
    if (rc != SQLITE_ROW ||
        sqlite3_column_type(s.get(), 0) != SQLITE_BLOB ||
        sqlite3_column_bytes(s.get(), 0) != 8) {
        return Check::error;
    }

    const auto* bytes =
        static_cast<const std::uint8_t*>(
            sqlite3_column_blob(s.get(), 0));

    if (!bytes) return Check::error;

    std::uint64_t highest = 0;
    if (!decode_replay_sequence(
            std::span<const std::uint8_t>(bytes, 8),
            highest)) {
        return Check::error;
    }

    return sequence > highest
        ? Check::allowed : Check::denied;
}

bool update_replay(
    sqlite3* db,
    std::string_view reporter,
    std::string_view epoch,
    std::uint64_t sequence)
{
    Statement s(
        db,
        "INSERT INTO health_report_replay_state "
        "(reporter_id, reporting_epoch, highest_sequence) "
        "VALUES (?1, ?2, ?3) "
        "ON CONFLICT(reporter_id, reporting_epoch) "
        "DO UPDATE SET highest_sequence=excluded.highest_sequence;");

    if (!s.get() ||
        !bind_id(s.get(), 1, reporter) ||
        !bind_id(s.get(), 2, epoch)) {
        return false;
    }

    const auto encoded = encode_replay_sequence(sequence);

    return sqlite3_bind_blob(
        s.get(), 3, encoded.data(),
        static_cast<int>(encoded.size()),
        SQLITE_TRANSIENT) == SQLITE_OK &&
        sqlite3_step(s.get()) == SQLITE_DONE;
}

} // namespace

ReplayAcceptanceResult SqliteReplayStateStoreV2::accept(
    std::string_view reporter,
    std::string_view relay,
    std::string_view epoch,
    std::uint64_t sequence)
{
    using R = ReplayAcceptanceResult;

    if (!db_ || quarantined_)
        return R::storage_error;

    if (!valid_id(reporter) ||
        !valid_id(relay) ||
        !valid_id(epoch) ||
        sequence == 0) {
        return R::rejected;
    }

    if (sqlite3_get_autocommit(db_) == 0) {
        quarantined_ = true;
        return R::storage_error;
    }

    if (!execute(db_, "BEGIN IMMEDIATE;")) {
        if (sqlite3_get_autocommit(db_) == 0)
            quarantined_ = true;
        return R::storage_error;
    }

    const auto rollback = [&]() {
        const bool ok = execute(db_, "ROLLBACK;");
        const bool idle = sqlite3_get_autocommit(db_) != 0;
        if (!ok || !idle) quarantined_ = true;
        return ok && idle;
    };

    const Check auth = authorization(
        db_, reporter, relay, epoch);

    if (auth != Check::allowed) {
        const bool ok = rollback();
        if (!ok || auth == Check::error)
            return R::storage_error;
        return R::rejected;
    }

    const Check replay = replay_check(
        db_, reporter, epoch, sequence);

    if (replay != Check::allowed) {
        const bool ok = rollback();
        if (!ok || replay == Check::error)
            return R::storage_error;
        return R::rejected;
    }

    if (!update_replay(db_, reporter, epoch, sequence)) {
        (void)rollback();
        return R::storage_error;
    }

    if (!execute(db_, "COMMIT;")) {
        (void)rollback();
        return R::storage_error;
    }

    if (sqlite3_get_autocommit(db_) == 0) {
        quarantined_ = true;
        return R::storage_error;
    }

    return R::accepted;
}

} // namespace aegis::persistence
