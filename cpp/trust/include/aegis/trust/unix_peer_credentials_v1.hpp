#pragma once

#ifndef __linux__
#error "UnixPeerCredentialsV1 requires Linux"
#endif

#include <sys/socket.h>
#include <sys/types.h>

#include <optional>

namespace aegis::trust {

enum class UnixPeerPidPolicyV1 {
    require_visible,
    allow_namespace_hidden,
};

struct UnixPeerIdentityV1 final {
    pid_t pid;
    uid_t uid;
    gid_t gid;
};

// Authentication only.
//
// The supplied descriptor must represent an already-connected
// Linux Unix-domain socket.
//
// The UID, GID and PID are obtained from the Linux kernel.
// Request payloads must never supply or override these values.
//
// SO_PEERCRED provides connection peer credentials. It does
// not prove that the peer process remains alive or that its
// credentials have remained unchanged since connection time.
//
// This function does not grant administrative authorization.
[[nodiscard]]
inline std::optional<UnixPeerIdentityV1>
authenticate_unix_peer_v1(
    int socket_fd,
    UnixPeerPidPolicyV1 pid_policy = UnixPeerPidPolicyV1::require_visible
) noexcept
{
    if (socket_fd < 0)
        return std::nullopt;

    int socket_type = 0;
    socklen_t type_length = sizeof(socket_type);

    if (::getsockopt(
            socket_fd,
            SOL_SOCKET,
            SO_TYPE,
            &socket_type,
            &type_length
        ) != 0)
        return std::nullopt;

    if (type_length != sizeof(socket_type))
        return std::nullopt;

    sockaddr_storage address{};
    socklen_t address_length = sizeof(address);

    if (::getsockname(
            socket_fd,
            reinterpret_cast<sockaddr*>(&address),
            &address_length
        ) != 0)
        return std::nullopt;

    if (address_length < sizeof(sa_family_t))
        return std::nullopt;

    if (address.ss_family != AF_UNIX)
        return std::nullopt;

    struct ucred credentials {};
    socklen_t credentials_length = sizeof(credentials);

    if (::getsockopt(
            socket_fd,
            SOL_SOCKET,
            SO_PEERCRED,
            &credentials,
            &credentials_length
        ) != 0)
        return std::nullopt;

    if (credentials_length != sizeof(credentials))
        return std::nullopt;

    if (credentials.pid < 0 ||
        (credentials.pid == 0 &&
         pid_policy != UnixPeerPidPolicyV1::allow_namespace_hidden))
        return std::nullopt;

    if (credentials.uid == static_cast<uid_t>(-1))
        return std::nullopt;

    if (credentials.gid == static_cast<gid_t>(-1))
        return std::nullopt;

    return UnixPeerIdentityV1{
        credentials.pid,
        credentials.uid,
        credentials.gid
    };
}

} // namespace aegis::trust
