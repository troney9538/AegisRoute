#pragma once

#include <aegis/trust/admin_request_gate_v1.hpp>
#include <aegis/persistence/sqlite_trusted_reporter_store_v3.hpp>

#include <cstdint>
#include <optional>
#include <string_view>

namespace aegis::trust {

// Authorization must precede all credential-store mutations.
//
// This adapter borrows the store. The caller must ensure
// that the validated V3 database connection remains alive.
//
// This class does not open sockets or databases.
class AuthorizedCredentialOperationsV1 final {
public:
    AuthorizedCredentialOperationsV1(
        std::optional<uid_t> administrator,
        persistence::SqliteTrustedReporterStoreV3& store
    ) noexcept
        : gate_(administrator),
          store_(store) {}

    [[nodiscard]]
    persistence::TrustedReporterStoreResultV3 install(
        int connected_socket,
        const persistence::TrustedReporterCredentialV3& credential
    )
    {
        if (!gate_.permits(
                connected_socket,
                AdminOperationV1::install_credential
            )) {
            return persistence::TrustedReporterStoreResultV3::rejected;
        }

        return store_.install(credential);
    }

    [[nodiscard]]
    persistence::TrustedReporterStoreResultV3 rotate(
        int connected_socket,
        const persistence::TrustedReporterCredentialV3& credential
    )
    {
        if (!gate_.permits(
                connected_socket,
                AdminOperationV1::rotate_credential
            )) {
            return persistence::TrustedReporterStoreResultV3::rejected;
        }

        // The V3 store enforces increasing credential versions.
        return store_.install(credential);
    }

    [[nodiscard]]
    persistence::TrustedReporterStoreResultV3 revoke(
        int connected_socket,
        std::string_view reporter_id,
        std::uint64_t revoked_at_ms
    )
    {
        if (!gate_.permits(
                connected_socket,
                AdminOperationV1::revoke_reporter
            )) {
            return persistence::TrustedReporterStoreResultV3::rejected;
        }

        return store_.revoke(reporter_id, revoked_at_ms);
    }

private:
    AdminRequestGateV1 gate_;
    persistence::SqliteTrustedReporterStoreV3& store_;
};

} // namespace aegis::trust
