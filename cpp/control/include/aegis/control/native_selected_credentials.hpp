#pragma once
#include <aegis/control/native_controller_sessions.hpp>

namespace aegis::control {

// The selector routes a connection to existing Controller-owned session state.
// It is untrusted metadata, never enrollment, authorization or a key source.
[[nodiscard]] inline bool serve_selected_native_credentials(
    int fd, NativeControllerSessions& sessions,
    std::chrono::milliseconds timeout = std::chrono::milliseconds{5000})
{
    using namespace credential_ipc_detail;
    Shutdown shutdown{fd};
    try {
        if (timeout.count() <= 0 || timeout.count() > 10000) return false;
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        std::vector<std::uint8_t> selector;
        if (!read_frame(fd, 6, 130, deadline, selector) || selector.size() < 3)
            return false;
        const std::size_t size = selector[0];
        if (size == 0 || size > 128 || selector.size() != size + 2) return false;
        const std::string id(selector.begin() + 1, selector.end() - 1);
        const auto direction = static_cast<ExtensionGrantDirection>(selector.back());
        if (!native_credential_identifier(id) ||
            (direction != ExtensionGrantDirection::outbound &&
             direction != ExtensionGrantDirection::return_path)) return false;
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now());
        if (remaining.count() <= 0) return false;
        return sessions.serve_connected(fd, id, direction, remaining);
    } catch (...) { return false; }
}

[[nodiscard]] inline bool request_selected_native_credentials(
    int fd, uid_t expected_server_uid,
    const NativeCredentialIpcSession& session,
    std::span<const NativeRelayTrustContext> trusted,
    const NativeTerminalTrustContext& terminal_trust,
    const crypto::Ed25519PrivateKey& identity_ed,
    const crypto::MlDsa65PrivateKey& identity_pq,
    NativeCredentialSet& output,
    std::chrono::milliseconds timeout = std::chrono::milliseconds{5000})
{
    using namespace credential_ipc_detail;
    Shutdown shutdown{fd};
    try {
        if (timeout.count() <= 0 || timeout.count() > 10000 ||
            !native_credential_identifier(session.session_id) ||
            !stream_peer(fd, expected_server_uid)) return false;
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        std::vector<std::uint8_t> selector{
            static_cast<std::uint8_t>(session.session_id.size())};
        selector.insert(selector.end(), session.session_id.begin(), session.session_id.end());
        selector.push_back(static_cast<std::uint8_t>(session.direction));
        if (!send_frame(fd, 6, selector, deadline)) return false;
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now());
        if (remaining.count() <= 0) return false;
        return request_native_credentials(fd, expected_server_uid, session,
            trusted, terminal_trust, identity_ed, identity_pq, output, remaining);
    } catch (...) { return false; }
}
} // namespace aegis::control
