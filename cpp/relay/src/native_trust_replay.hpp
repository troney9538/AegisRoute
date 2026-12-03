#pragma once

#include <sqlite3.h>

#include <array>
#include <cstdint>

namespace aegis::relay {

// Borrow an independently provisioned SQLite connection.
// One database is dedicated to one relay Trust identity.
class NativeTrustReplay final {
public:
    explicit NativeTrustReplay(sqlite3* database)
        : database_(database)
    {}

    NativeTrustReplay(const NativeTrustReplay&) = delete;

    NativeTrustReplay& operator=(
        const NativeTrustReplay&) = delete;

    [[nodiscard]] bool consume(std::uint64_t sequence)
    {
        if (!database_ || quarantined_ || sequence == 0)
            return false;

        if (!execute("BEGIN IMMEDIATE")) {
            quarantined_ = true;
            return false;
        }

        constexpr auto sql =
            "INSERT INTO native_trust_sequence(id,sequence)"
            " VALUES(1,?1)"
            " ON CONFLICT(id) DO UPDATE"
            " SET sequence=excluded.sequence"
            " WHERE excluded.sequence>"
            " native_trust_sequence.sequence";

        sqlite3_stmt* statement = nullptr;

        if (sqlite3_prepare_v2(
                database_, sql, -1,
                &statement, nullptr) != SQLITE_OK) {
            sqlite3_finalize(statement);
            return fail();
        }

        std::array<unsigned char, 8> encoded{};

        for (unsigned i = 0; i < 8; ++i) {
            encoded[7 - i] =
                static_cast<unsigned char>(
                    sequence >> (i * 8));
        }

        const bool bound =
            sqlite3_bind_blob(
                statement,
                1,
                encoded.data(),
                static_cast<int>(encoded.size()),
                SQLITE_TRANSIENT) == SQLITE_OK;

        const bool completed =
            bound &&
            sqlite3_step(statement) == SQLITE_DONE;

        const bool advanced =
            completed &&
            sqlite3_changes(database_) == 1;

        const int finalized =
            sqlite3_finalize(statement);

        if (!completed || finalized != SQLITE_OK)
            return fail();

        if (!execute("COMMIT"))
            return fail();

        return advanced;
    }

    [[nodiscard]] bool quarantined() const noexcept
    {
        return quarantined_;
    }

private:
    bool execute(const char* sql)
    {
        return sqlite3_exec(
            database_, sql,
            nullptr, nullptr, nullptr) == SQLITE_OK;
    }

    bool fail()
    {
        sqlite3_exec(
            database_, "ROLLBACK",
            nullptr, nullptr, nullptr);

        quarantined_ = true;
        return false;
    }

    sqlite3* database_{};
    bool quarantined_{false};
};

} // namespace aegis::relay
