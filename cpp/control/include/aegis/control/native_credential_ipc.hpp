#pragma once

#include <aegis/control/native_credential_wire.hpp>
#include <aegis/trust/admin_socket_io_v1.hpp>
#include <aegis/trust/unix_peer_credentials_v1.hpp>

#include <openssl/rand.h>
#include <cerrno>
#include <limits>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace aegis::control {

// Must be populated from the service's authenticated session ownership
// and current Trust, never from a credential request.
struct NativeCredentialIpcSession {
    uid_t authorized_uid{};
    std::string session_id{};
    std::string initiator_id{};
    crypto::HybridPublicKeys initiator_keys{};
    ExtensionGrantDirection direction{};
};

namespace credential_ipc_detail {

using Deadline = std::chrono::steady_clock::time_point;

struct Shutdown final {
    int fd;
    ~Shutdown() {
        if (fd >= 0)
            (void)::shutdown(fd, SHUT_RDWR);
    }
};

[[nodiscard]] inline bool stream_peer(int fd, uid_t expected_uid)
{
    const auto peer = trust::authenticate_unix_peer_v1(fd);
    int type{};
    socklen_t length = sizeof(type);
    return peer && peer->uid == expected_uid &&
        ::getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &length) == 0 &&
        length == sizeof(type) && type == SOCK_STREAM;
}

[[nodiscard]] inline bool send_exact(
    int fd, std::span<const std::uint8_t> bytes, Deadline deadline)
{
    std::size_t offset{};
    while (offset < bytes.size()) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline)
            return false;
        const auto remaining = std::chrono::duration_cast<
            std::chrono::milliseconds>(deadline - now).count();
        const auto wait = static_cast<int>(
            std::clamp<std::int64_t>(remaining, 1, 5000));
        pollfd descriptor{fd, POLLOUT, 0};
        const int ready = ::poll(&descriptor, 1, wait);
        if (ready < 0 && errno == EINTR)
            continue;
        if (ready < 0 ||
            (ready > 0 &&
             (descriptor.revents & (POLLERR | POLLNVAL | POLLHUP)) != 0))
            return false;
        if (ready == 0)
            continue;
        const auto sent = ::send(
            fd, bytes.data() + offset, bytes.size() - offset,
            MSG_DONTWAIT | MSG_NOSIGNAL);
        if (sent < 0 &&
            (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK))
            continue;
        if (sent <= 0)
            return false;
        offset += static_cast<std::size_t>(sent);
    }
    return true;
}

[[nodiscard]] inline bool send_frame(
    int fd, std::uint8_t type,
    std::span<const std::uint8_t> payload, Deadline deadline)
{
    if (payload.empty() ||
        payload.size() > max_native_credential_wire_size)
        return false;
    std::array<std::uint8_t, 10> header{
        'A', 'G', 'C', 'I', 1, type, 0, 0, 0, 0
    };
    const auto size = static_cast<std::uint32_t>(payload.size());
    for (unsigned i = 0; i < 4; ++i)
        header[6 + i] =
            static_cast<std::uint8_t>(size >> (24 - 8 * i));
    return send_exact(fd, header, deadline) &&
           send_exact(fd, payload, deadline);
}

[[nodiscard]] inline bool read_frame(
    int fd, std::uint8_t expected_type, std::size_t maximum,
    Deadline deadline, std::vector<std::uint8_t>& output)
{
    std::array<std::uint8_t, 10> header{};
    if (trust::detail::read_exact_v1(fd, header, deadline) !=
            trust::AdminReadResultV1::success ||
        header[0] != 'A' || header[1] != 'G' ||
        header[2] != 'C' || header[3] != 'I' ||
        header[4] != 1 || header[5] != expected_type)
        return false;
    std::uint32_t length{};
    for (unsigned i = 6; i < 10; ++i)
        length = (length << 8) | header[i];
    if (length == 0 || length > maximum ||
        length > max_native_credential_wire_size)
        return false;
    std::vector<std::uint8_t> candidate(length);
    if (trust::detail::read_exact_v1(fd, candidate, deadline) !=
            trust::AdminReadResultV1::success)
        return false;
    output = std::move(candidate);
    return true;
}

[[nodiscard]] inline bool require_eof(int fd, Deadline deadline)
{
    std::array<std::uint8_t, 1> extra{};
    return trust::detail::read_exact_v1(fd, extra, deadline) ==
        trust::AdminReadResultV1::disconnected;
}

[[nodiscard]] inline bool request_body(
    const NativeCredentialIpcSession& session,
    const std::array<std::uint8_t, 32>& nonce,
    std::vector<std::uint8_t>& output)
{
    if (!native_credential_identifier(session.session_id) ||
        !native_credential_identifier(session.initiator_id) ||
        (session.direction != ExtensionGrantDirection::outbound &&
         session.direction != ExtensionGrantDirection::return_path) ||
        !std::any_of(nonce.begin(), nonce.end(),
                     [](auto value) { return value != 0; }))
        return false;

    constexpr std::string_view domain{
        "AegisRoute/NativeCredentialRequest/v1"
    };
    std::vector<std::uint8_t> bytes(domain.begin(), domain.end());
    bytes.push_back(0);
    bytes.insert(bytes.end(), nonce.begin(), nonce.end());
    const auto uid = static_cast<std::uint64_t>(session.authorized_uid);
    for (int shift = 56; shift >= 0; shift -= 8)
        bytes.push_back(static_cast<std::uint8_t>(uid >> shift));
    for (const auto* text : {&session.session_id, &session.initiator_id}) {
        bytes.push_back(static_cast<std::uint8_t>(text->size()));
        bytes.insert(bytes.end(), text->begin(), text->end());
    }
    bytes.push_back(static_cast<std::uint8_t>(session.direction));
    output = std::move(bytes);
    return true;
}

} // namespace credential_ipc_detail

// One transaction per connected Unix stream; this function shuts it down.
// Listener ownership, socket permissions, session lookup, and service
// provisioning belong to the caller. No runtime privilege escalation.
//
// current_authorization() must consult current session/Trust authorization.
// issue(nonce, set) must use Controller-owned allocation and keys, bind
// set.delivery_nonce to nonce, and sign the resulting complete set.
template<typename CurrentAuthorization, typename Issue>
[[nodiscard]] bool serve_native_credentials(
    int fd,
    const NativeCredentialIpcSession& session,
    const CurrentAuthorization& current_authorization,
    const Issue& issue,
    std::chrono::milliseconds timeout = std::chrono::milliseconds{5000})
{
    using namespace credential_ipc_detail;
    Shutdown shutdown{fd};
    try {
        if (timeout.count() <= 0 || timeout.count() > 10000 ||
            !stream_peer(fd, session.authorized_uid) ||
            !current_authorization())
            return false;

        const auto deadline =
            std::chrono::steady_clock::now() + timeout;
        std::array<std::uint8_t, 32> nonce{};
        if (RAND_bytes(nonce.data(), static_cast<int>(nonce.size())) != 1)
            return false;

        std::vector<std::uint8_t> body{}, request{};
        if (!request_body(session, nonce, body) ||
            !send_frame(fd, 1, nonce, deadline) ||
            !read_frame(fd, 2, 8192, deadline, request) ||
            !require_eof(fd, deadline) ||
            request.size() != body.size() +
                native_credential_signature_size ||
            !std::equal(body.begin(), body.end(), request.begin()))
            return false;

        crypto::HybridSignature signature{};
        auto signed_bytes =
            std::span<const std::uint8_t>(request).subspan(body.size());
        std::copy_n(
            signed_bytes.begin(), signature.ed25519.size(),
            signature.ed25519.begin());
        signed_bytes = signed_bytes.subspan(signature.ed25519.size());
        std::copy(
            signed_bytes.begin(), signed_bytes.end(),
            signature.ml_dsa_65.begin());

        if (!crypto::hybrid_verify(
                session.initiator_keys, body, signature) ||
            !current_authorization())
            return false;

        NativeCredentialSet credentials{};
        if (!issue(nonce, credentials) ||
            credentials.delivery_nonce != nonce ||
            credentials.session_id != session.session_id ||
            credentials.initiator_id != session.initiator_id ||
            !same_native_credential_keys(
                credentials.initiator_keys, session.initiator_keys) ||
            credentials.direction != session.direction ||
            !current_authorization() ||
            std::chrono::steady_clock::now() >= deadline)
            return false;

        std::vector<std::uint8_t> wire{};
        return encode_native_credential_wire(credentials, wire) &&
               send_frame(fd, 3, wire, deadline);
    } catch (...) {
        return false;
    }
}

// The client independently pins the server UID and expected session/Trust.
// Request possession and response authenticity both require hybrid crypto.
[[nodiscard]] inline bool request_native_credentials(
    int fd,
    uid_t expected_server_uid,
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
            session.authorized_uid != ::geteuid() ||
            !stream_peer(fd, expected_server_uid))
            return false;

        const auto deadline =
            std::chrono::steady_clock::now() + timeout;
        std::vector<std::uint8_t> challenge{};
        if (!read_frame(fd, 1, 32, deadline, challenge) ||
            challenge.size() != 32)
            return false;

        std::array<std::uint8_t, 32> nonce{};
        std::copy(challenge.begin(), challenge.end(), nonce.begin());
        std::vector<std::uint8_t> body{};
        crypto::HybridSignature signature{};
        if (!request_body(session, nonce, body) ||
            !crypto::hybrid_sign(
                identity_ed, identity_pq, body, signature))
            return false;

        body.insert(body.end(), signature.ed25519.begin(),
                    signature.ed25519.end());
        body.insert(body.end(), signature.ml_dsa_65.begin(),
                    signature.ml_dsa_65.end());

        std::vector<std::uint8_t> wire{};
        NativeCredentialSet candidate{};
        if (!send_frame(fd, 2, body, deadline) ||
            ::shutdown(fd, SHUT_WR) != 0 ||
            !read_frame(
                fd, 3, max_native_credential_wire_size, deadline, wire) ||
            !require_eof(fd, deadline) ||
            !decode_native_credential_wire(wire, candidate) ||
            candidate.delivery_nonce != nonce ||
            !verify_native_credential_set(
                candidate, session.session_id, session.initiator_id,
                session.initiator_keys, session.direction,
                trusted, terminal_trust, native_credential_time()))
            return false;

        output = std::move(candidate);
        return true;
    } catch (...) {
        return false;
    }
}

} // namespace aegis::control
