#pragma once

#include <aegis/trust/admin_authorization_v1.hpp>
#include <aegis/trust/unix_peer_credentials_v1.hpp>

#include <optional>

namespace aegis::trust {

// Authenticates a connected local Unix socket peer and
// authorizes a specific administrative operation.
//
// This gate does not parse requests, open sockets,
// modify credentials, or access persistent storage.
class AdminRequestGateV1 final {
public:
    explicit AdminRequestGateV1(
        std::optional<uid_t> administrator
    ) noexcept
        : authorization_(administrator) {}

    [[nodiscard]]
    bool permits(
        int connected_socket,
        AdminOperationV1 operation
    ) const noexcept
    {
        const auto peer =
            authenticate_unix_peer_v1(connected_socket);

        if (!peer.has_value())
            return false;

        return authorization_.permits(
            peer->uid,
            operation
        );
    }

private:
    AdminAuthorizationV1 authorization_;
};

} // namespace aegis::trust
