#pragma once

#include <aegis/control/health_report_coordinator_v2.hpp>
#include <aegis/persistence/sqlite_trusted_reporter_store_v3.hpp>

#include <cstdint>
#include <string_view>

namespace aegis::control {

// Read-only adapter between the Control Plane's trusted-key
// interface and the durable V3 credential store.
//
// The referenced store must outlive this adapter.
// The store's SQLite connection must already be validated
// as V3 and exclusively managed by its authorized owner.
//
// This adapter does not authorize credential administration,
// open a database, or bypass reporter/relay scope checks.
class SqliteTrustedReporterKeysV3 final
    : public TrustedReporterKeysV2 {
public:
    explicit SqliteTrustedReporterKeysV3(
        const persistence::SqliteTrustedReporterStoreV3& store
    ) noexcept
        : store_(store) {}

    // Reject temporary stores: this adapter borrows its store.
    SqliteTrustedReporterKeysV3(
        persistence::SqliteTrustedReporterStoreV3&&
    ) = delete;

    SqliteTrustedReporterKeysV3(
        const persistence::SqliteTrustedReporterStoreV3&&
    ) = delete;

    [[nodiscard]]
    bool resolve(
        std::string_view reporter_id,
        std::string_view relay_id,
        std::uint64_t now_unix_ms,
        crypto::HybridPublicKeys& output
    ) const override
    {
        // Never return keys left over from a previous lookup.
        output = {};

        return store_.resolve(
            reporter_id,
            relay_id,
            now_unix_ms,
            output
        );
    }

private:
    const persistence::SqliteTrustedReporterStoreV3& store_;
};

} // namespace aegis::control
