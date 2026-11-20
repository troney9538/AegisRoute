#pragma once

#include <aegis/persistence/sqlite_open_policy.hpp>

#include <sqlite3.h>

namespace aegis::persistence {

// Normal operation opens existing persistent state only.
//
// SQLITE_OPEN_CREATE and SQLITE_OPEN_URI are deliberately
// excluded. Provisioning requires a separate authorized path.
//
// FULLMUTEX provides SQLite connection-level serialization,
// but callers must still respect connection ownership and
// lifetime requirements.
[[nodiscard]]
constexpr int sqlite_open_flags(
    SqliteOpenPolicy policy
) noexcept
{
    switch (policy) {
        case SqliteOpenPolicy::existing_only:
            return SQLITE_OPEN_READWRITE |
                   SQLITE_OPEN_FULLMUTEX |
                   SQLITE_OPEN_NOFOLLOW |
                   SQLITE_OPEN_EXRESCODE;

        case SqliteOpenPolicy::explicit_provisioning:
            // Provisioning remains disabled.
            return 0;
    }

    return 0;
}

} // namespace aegis::persistence
