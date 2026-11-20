#pragma once

#include <cstdint>
#include <string_view>

struct sqlite3;

namespace aegis::persistence {

enum class AuthorizationResult {
    applied,
    rejected,
    storage_error
};

// Requires an exclusively managed, validated V2 SQLite connection.
// Authorization of the caller is an external responsibility.
// This component does not own its SQLite connection.
class SqliteReporterAuthorizationV2 final {
public:
    explicit SqliteReporterAuthorizationV2(sqlite3* db) noexcept
        : db_(db) {}

    SqliteReporterAuthorizationV2(
        const SqliteReporterAuthorizationV2&) = delete;
    SqliteReporterAuthorizationV2& operator=(
        const SqliteReporterAuthorizationV2&) = delete;

    [[nodiscard]]
    AuthorizationResult authorize(
        std::string_view reporter,
        std::string_view relay);

    [[nodiscard]]
    AuthorizationResult revoke_authorization(
        std::string_view reporter,
        std::string_view relay);

    [[nodiscard]]
    AuthorizationResult issue_epoch(
        std::string_view reporter,
        std::string_view epoch,
        std::int64_t issued_at_ms);

    [[nodiscard]]
    AuthorizationResult revoke_epoch(
        std::string_view reporter,
        std::string_view epoch,
        std::int64_t revoked_at_ms);

private:
    sqlite3* db_;
    bool quarantined_ = false;

    AuthorizationResult execute_change(
        const char* sql,
        std::string_view reporter,
        std::string_view value,
        std::int64_t timestamp,
        bool uses_timestamp);
};

} // namespace aegis::persistence
