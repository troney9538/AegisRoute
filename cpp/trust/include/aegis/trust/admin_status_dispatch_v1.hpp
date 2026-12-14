#pragma once

#include <aegis/trust/admin_socket_io_v1.hpp>
#include <aegis/trust/runtime_status_authorization_v1.hpp>

#include <chrono>
#include <sys/types.h>

namespace aegis::trust {

enum class AdminDispatchResultV1 {
    status_accepted,
    authentication_failed,
    read_failed,
    mutation_disabled
};

struct AdminDispatchOutcomeV1 {
    AdminDispatchResultV1 result{
        AdminDispatchResultV1::authentication_failed
    };
    AdminReadResultV1 read_result{
        AdminReadResultV1::socket_error
    };
};

[[nodiscard]]
inline AdminDispatchOutcomeV1 dispatch_admin_status_v1(
    int connected_socket,
    const RuntimeStatusAuthorizationV1& authorization,
    std::chrono::milliseconds timeout =
        std::chrono::milliseconds{3000}
)
{
    AdminDispatchOutcomeV1 outcome{};

    // Authentication and authorization must precede
    // request processing. Fail closed for unauthorized peers.
    if (!authorization.permits_socket(connected_socket))
        return outcome;

    AdminRequestFrameV1 request;

    outcome.read_result = read_admin_request_v1(
        connected_socket,
        request,
        timeout
    );

    if (outcome.read_result != AdminReadResultV1::success) {
        outcome.result = AdminDispatchResultV1::read_failed;
        return outcome;
    }

    if (request.header.operation ==
        AdminRequestTypeV1::status) {
        outcome.result = AdminDispatchResultV1::status_accepted;
        return outcome;
    }

    // Credential changes remain disabled at this stage.
    outcome.result = AdminDispatchResultV1::mutation_disabled;
    return outcome;
}

} // namespace aegis::trust
