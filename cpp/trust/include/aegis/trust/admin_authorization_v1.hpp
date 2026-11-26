#pragma once

#include <sys/types.h>

#include <optional>

namespace aegis::trust {

// Authorization policy only.
//
// The caller MUST obtain the peer UID from a trusted operating-
// system authentication mechanism. Never use an unverified UID
// supplied in a request payload.
//
// This policy does not open sockets, authenticate a peer,
// authorize database ownership, or mutate credentials.
enum class AdminOperationV1 {
    install_credential,
    rotate_credential,
    revoke_reporter
};

class AdminAuthorizationV1 final {
public:
    explicit AdminAuthorizationV1(
        std::optional<uid_t> authorized_administrator
    ) noexcept
        : administrator_(authorized_administrator) {}

    [[nodiscard]]
    bool permits(
        std::optional<uid_t> verified_peer_uid,
        AdminOperationV1 operation
    ) const noexcept
    {
        if (!administrator_.has_value() ||
            !verified_peer_uid.has_value())
            return false;

        if (*administrator_ == static_cast<uid_t>(-1) ||
            *verified_peer_uid == static_cast<uid_t>(-1))
            return false;

        if (*verified_peer_uid != *administrator_)
            return false;

        switch (operation) {
            case AdminOperationV1::install_credential:
            case AdminOperationV1::rotate_credential:
            case AdminOperationV1::revoke_reporter:
                return true;
        }

        return false;
    }

private:
    std::optional<uid_t> administrator_;
};

} // namespace aegis::trust
