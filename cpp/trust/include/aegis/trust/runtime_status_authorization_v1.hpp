#pragma once

#include <aegis/trust/unix_peer_credentials_v1.hpp>

#include <optional>
#include <sys/types.h>

namespace aegis::trust {

// Authorization for read-only runtime status requests.
//
// This does not authorize credential installation,
// rotation, revocation, or any database mutation.
class RuntimeStatusAuthorizationV1 final {
public:
    explicit RuntimeStatusAuthorizationV1(
        std::optional<uid_t> authorized_runtime_uid
    ) noexcept
        : runtime_uid_(authorized_runtime_uid)
    {
    }

    [[nodiscard]]
    bool permits_uid(
        std::optional<uid_t> verified_peer_uid
    ) const noexcept
    {
        if (!runtime_uid_ || !verified_peer_uid)
            return false;

        if (*runtime_uid_ == static_cast<uid_t>(-1) ||
            *verified_peer_uid == static_cast<uid_t>(-1))
            return false;

        return *runtime_uid_ == *verified_peer_uid;
    }

    [[nodiscard]]
    bool permits_socket(int connected_socket) const noexcept
    {
        // A host or sibling container caller may have no visible PID.
        // Read-only status still requires the kernel-reported UID below.
        const auto peer = authenticate_unix_peer_v1(
            connected_socket, UnixPeerPidPolicyV1::allow_namespace_hidden
        );

        if (!peer)
            return false;

        return permits_uid(peer->uid);
    }

private:
    std::optional<uid_t> runtime_uid_;
};

} // namespace aegis::trust
