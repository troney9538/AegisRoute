#include <aegis/persistence/sqlite_trusted_reporter_store_v3.hpp>

#include <sqlite3.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <limits>
#include <string_view>

namespace aegis::persistence {
namespace {

using Result = TrustedReporterStoreResultV3;

bool valid_id(std::string_view id)
{
    return !id.empty() &&
        id.find('\0') == std::string_view::npos &&
        id.size() <=
            static_cast<std::size_t>(
                std::numeric_limits<int>::max());
}

bool valid_timestamp(std::uint64_t value)
{
    return value > 0 &&
        value <= static_cast<std::uint64_t>(
            std::numeric_limits<std::int64_t>::max());
}

template <typename Array>
bool nonzero(const Array& value)
{
    return std::any_of(
        value.begin(), value.end(),
        [](std::uint8_t byte) { return byte != 0; });
}

std::array<std::uint8_t, 8> encode_version(
    std::uint64_t version)
{
    std::array<std::uint8_t, 8> bytes{};

    for (int index = 7; index >= 0; --index) {
        bytes[static_cast<std::size_t>(index)] =
            static_cast<std::uint8_t>(version & 0xffU);
        version >>= 8U;
    }

    return bytes;
}

bool execute(sqlite3* db, const char* command)
{
    return sqlite3_exec(
        db, command, nullptr, nullptr, nullptr
    ) == SQLITE_OK;
}

class Statement final {
public:
    Statement(sqlite3* db, const char* sql)
    {
        if (sqlite3_prepare_v2(
                db, sql, -1, &statement_, nullptr
            ) != SQLITE_OK) {
            statement_ = nullptr;
        }
    }

    ~Statement()
    {
        if (statement_)
            (void)sqlite3_finalize(statement_);
    }

    Statement(const Statement&) = delete;
    Statement& operator=(const Statement&) = delete;

    sqlite3_stmt* get() const noexcept
    {
        return statement_;
    }

    int finish() noexcept
    {
        if (!statement_)
            return SQLITE_MISUSE;

        sqlite3_stmt* old = statement_;
        statement_ = nullptr;
        return sqlite3_finalize(old);
    }

private:
    sqlite3_stmt* statement_{nullptr};
};

bool bind_text(
    sqlite3_stmt* statement,
    int index,
    std::string_view text)
{
    return sqlite3_bind_text(
        statement,
        index,
        text.data(),
        static_cast<int>(text.size()),
        SQLITE_TRANSIENT
    ) == SQLITE_OK;
}

template <typename Array>
bool bind_blob(
    sqlite3_stmt* statement,
    int index,
    const Array& bytes)
{
    return sqlite3_bind_blob(
        statement,
        index,
        bytes.data(),
        static_cast<int>(bytes.size()),
        SQLITE_TRANSIENT
    ) == SQLITE_OK;
}

bool bind_time(
    sqlite3_stmt* statement,
    int index,
    std::uint64_t timestamp)
{
    return sqlite3_bind_int64(
        statement,
        index,
        static_cast<sqlite3_int64>(timestamp)
    ) == SQLITE_OK;
}

bool valid_credential(
    const TrustedReporterCredentialV3& c)
{
    if (!valid_id(c.reporter_id) ||
        c.version == 0 ||
        !valid_timestamp(c.not_before_ms) ||
        !valid_timestamp(c.not_after_ms) ||
        c.not_after_ms <= c.not_before_ms ||
        c.authorized_relays.empty() ||
        !nonzero(c.public_keys.ed25519) ||
        !nonzero(c.public_keys.ml_dsa_65)) {
        return false;
    }

    return std::all_of(
        c.authorized_relays.begin(),
        c.authorized_relays.end(),
        [](const std::string& relay) {
            return valid_id(relay);
        });
}

} // namespace

TrustedReporterStoreResultV3
SqliteTrustedReporterStoreV3::install(
    const TrustedReporterCredentialV3& c)
{
    if (!valid_credential(c))
        return Result::rejected;

    if (!database_ || quarantined_)
        return Result::storage_error;

    if (sqlite3_get_autocommit(database_) == 0) {
        quarantined_ = true;
        return Result::storage_error;
    }

    if (!execute(database_, "BEGIN IMMEDIATE;")) {
        quarantined_ = true;
        return Result::storage_error;
    }

    bool success = true;
    bool policy_rejection = false;
    const auto version = encode_version(c.version);

    {
        Statement statement(
            database_,
            "INSERT INTO trusted_reporter_credential_history "
            "(reporter_id,credential_version,not_before_ms,"
            "not_after_ms,ed25519_public_key,"
            "ml_dsa_65_public_key) VALUES (?,?,?,?,?,?);"
        );

        auto* s = statement.get();

        if (!s ||
            !bind_text(s, 1, c.reporter_id) ||
            !bind_blob(s, 2, version) ||
            !bind_time(s, 3, c.not_before_ms) ||
            !bind_time(s, 4, c.not_after_ms) ||
            !bind_blob(s, 5, c.public_keys.ed25519) ||
            !bind_blob(s, 6, c.public_keys.ml_dsa_65)) {
            success = false;
        } else {
            const int step = sqlite3_step(s);
            if (step != SQLITE_DONE ||
                sqlite3_changes(database_) != 1) {
                success = false;
                policy_rejection =
                    (step & 0xff) == SQLITE_CONSTRAINT;
            }
        }

        if (s && statement.finish() != SQLITE_OK)
            success = false;
    }

    if (success) {
        for (const auto& relay : c.authorized_relays) {
            Statement statement(
                database_,
                "INSERT INTO trusted_reporter_credential_relays "
                "(reporter_id,credential_version,relay_id) "
                "VALUES (?,?,?);"
            );

            auto* s = statement.get();

            if (!s ||
                !bind_text(s, 1, c.reporter_id) ||
                !bind_blob(s, 2, version) ||
                !bind_text(s, 3, relay)) {
                success = false;
            } else {
                const int step = sqlite3_step(s);
                if (step != SQLITE_DONE ||
                    sqlite3_changes(database_) != 1) {
                    success = false;
                    policy_rejection =
                        (step & 0xff) == SQLITE_CONSTRAINT;
                }
            }

            if (s && statement.finish() != SQLITE_OK)
                success = false;

            if (!success)
                break;
        }
    }

    if (success) {
        Statement statement(
            database_,
            "INSERT INTO trusted_reporter_identity_state "
            "(reporter_id,current_version,revoked_at_ms) "
            "VALUES (?,?,NULL) "
            "ON CONFLICT(reporter_id) DO UPDATE SET "
            "current_version=excluded.current_version "
            "WHERE revoked_at_ms IS NULL "
            "AND current_version < excluded.current_version;"
        );

        auto* s = statement.get();

        if (!s ||
            !bind_text(s, 1, c.reporter_id) ||
            !bind_blob(s, 2, version)) {
            success = false;
        } else {
            const int step = sqlite3_step(s);
            if (step != SQLITE_DONE) {
                success = false;
                policy_rejection =
                    (step & 0xff) == SQLITE_CONSTRAINT;
            } else if (sqlite3_changes(database_) != 1) {
                success = false;
                policy_rejection = true;
            }
        }

        if (s && statement.finish() != SQLITE_OK)
            success = false;
    }

    if (!success) {
        const bool rolled_back =
            execute(database_, "ROLLBACK;") &&
            sqlite3_get_autocommit(database_) != 0;

        if (!rolled_back || !policy_rejection) {
            quarantined_ = true;
            return Result::storage_error;
        }

        return Result::rejected;
    }

    if (!execute(database_, "COMMIT;") ||
        sqlite3_get_autocommit(database_) == 0) {
        quarantined_ = true;
        (void)execute(database_, "ROLLBACK;");
        return Result::storage_error;
    }

    return Result::applied;
}

TrustedReporterStoreResultV3
SqliteTrustedReporterStoreV3::revoke(
    std::string_view reporter_id,
    std::uint64_t revoked_at_ms)
{
    if (!valid_id(reporter_id) ||
        !valid_timestamp(revoked_at_ms))
        return Result::rejected;

    if (!database_ || quarantined_)
        return Result::storage_error;

    if (sqlite3_get_autocommit(database_) == 0) {
        quarantined_ = true;
        return Result::storage_error;
    }

    if (!execute(database_, "BEGIN IMMEDIATE;")) {
        quarantined_ = true;
        return Result::storage_error;
    }

    bool success = false;
    bool policy_rejection = false;

    {
        Statement statement(
            database_,
            "UPDATE trusted_reporter_identity_state "
            "SET revoked_at_ms=? "
            "WHERE reporter_id=? "
            "AND revoked_at_ms IS NULL;"
        );

        auto* s = statement.get();

        if (s &&
            bind_time(s, 1, revoked_at_ms) &&
            bind_text(s, 2, reporter_id)) {
            const int step = sqlite3_step(s);

            if (step == SQLITE_DONE) {
                success = sqlite3_changes(database_) == 1;
                policy_rejection = !success;
            } else {
                policy_rejection =
                    (step & 0xff) == SQLITE_CONSTRAINT;
            }
        }

        if (s && statement.finish() != SQLITE_OK) {
            success = false;
            policy_rejection = false;
        }
    }

    if (!success) {
        const bool rolled_back =
            execute(database_, "ROLLBACK;") &&
            sqlite3_get_autocommit(database_) != 0;

        if (!rolled_back || !policy_rejection) {
            quarantined_ = true;
            return Result::storage_error;
        }

        return Result::rejected;
    }

    if (!execute(database_, "COMMIT;") ||
        sqlite3_get_autocommit(database_) == 0) {
        quarantined_ = true;
        (void)execute(database_, "ROLLBACK;");
        return Result::storage_error;
    }

    return Result::applied;
}

bool SqliteTrustedReporterStoreV3::resolve(
    std::string_view reporter_id,
    std::string_view relay_id,
    std::uint64_t now_ms,
    crypto::HybridPublicKeys& output) const
{
    output = {};

    if (!valid_id(reporter_id) ||
        !valid_id(relay_id) ||
        !valid_timestamp(now_ms) ||
        !database_ ||
        quarantined_) {
        return false;
    }

    if (sqlite3_get_autocommit(database_) == 0) {
        quarantined_ = true;
        return false;
    }

    Statement statement(
        database_,
        "SELECT h.ed25519_public_key,"
        "h.ml_dsa_65_public_key "
        "FROM trusted_reporter_identity_state AS i "
        "JOIN trusted_reporter_credential_history AS h "
        "ON h.reporter_id=i.reporter_id "
        "AND h.credential_version=i.current_version "
        "JOIN trusted_reporter_credential_relays AS r "
        "ON r.reporter_id=h.reporter_id "
        "AND r.credential_version=h.credential_version "
        "WHERE i.reporter_id=? "
        "AND i.revoked_at_ms IS NULL "
        "AND r.relay_id=? "
        "AND h.not_before_ms<=? "
        "AND h.not_after_ms>?;"
    );

    auto* s = statement.get();

    if (!s ||
        !bind_text(s, 1, reporter_id) ||
        !bind_text(s, 2, relay_id) ||
        !bind_time(s, 3, now_ms) ||
        !bind_time(s, 4, now_ms)) {
        quarantined_ = true;
        return false;
    }

    const int first = sqlite3_step(s);

    if (first == SQLITE_DONE) {
        if (statement.finish() != SQLITE_OK)
            quarantined_ = true;
        return false;
    }

    if (first != SQLITE_ROW) {
        quarantined_ = true;
        return false;
    }

    if (sqlite3_column_type(s, 0) != SQLITE_BLOB ||
        sqlite3_column_type(s, 1) != SQLITE_BLOB ||
        sqlite3_column_bytes(s, 0) != 32 ||
        sqlite3_column_bytes(s, 1) != 1952) {
        quarantined_ = true;
        return false;
    }

    const auto* ed = static_cast<const std::uint8_t*>(
        sqlite3_column_blob(s, 0));
    const auto* ml = static_cast<const std::uint8_t*>(
        sqlite3_column_blob(s, 1));

    if (!ed || !ml) {
        quarantined_ = true;
        return false;
    }

    crypto::HybridPublicKeys candidate{};

    std::copy_n(
        ed, candidate.ed25519.size(),
        candidate.ed25519.begin());

    std::copy_n(
        ml, candidate.ml_dsa_65.size(),
        candidate.ml_dsa_65.begin());

    if (!nonzero(candidate.ed25519) ||
        !nonzero(candidate.ml_dsa_65)) {
        quarantined_ = true;
        return false;
    }

    const int second = sqlite3_step(s);
    const int finalized = statement.finish();

    if (second != SQLITE_DONE || finalized != SQLITE_OK) {
        quarantined_ = true;
        return false;
    }

    output = candidate;
    return true;
}

} // namespace aegis::persistence
