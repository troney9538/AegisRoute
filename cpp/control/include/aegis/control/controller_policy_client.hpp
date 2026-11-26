#pragma once

#include <aegis/control/route_policy.hpp>
#include <aegis/control/route_protocol_v2.hpp>

#include <array>
#include <vector>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <string>

#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

namespace aegis::control {

class ControllerPolicyClient {
public:
    explicit ControllerPolicyClient(std::string socket_path)
        : socket_path_(std::move(socket_path)) {}

    // AGP2: authorize three- or four-hop routes.
    // The legacy array overload below retains AGP1 compatibility.
    [[nodiscard]] bool approve(
        const std::vector<std::string>& relays) const
    {
        const auto request = protocol::encode_request(relays);

        if (request.empty() ||
            socket_path_.empty() ||
            socket_path_[0] != '/' ||
            socket_path_.size() >= sizeof(sockaddr_un::sun_path)) {
            return false;
        }

        const int fd = ::socket(
            AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);

        if (fd < 0)
            return false;

        struct Guard {
            int fd;
            ~Guard() { ::close(fd); }
        } guard{fd};

        sockaddr_un address{};
        address.sun_family = AF_UNIX;
        std::memcpy(
            address.sun_path,
            socket_path_.c_str(),
            socket_path_.size() + 1);

        const int connected = ::connect(
            fd,
            reinterpret_cast<sockaddr*>(&address),
            sizeof(address));

        if (connected != 0 && errno != EINPROGRESS)
            return false;

        if (!wait_for(fd, POLLOUT))
            return false;

        int socket_error = 0;
        socklen_t error_size = sizeof(socket_error);

        if (::getsockopt(
                fd, SOL_SOCKET, SO_ERROR,
                &socket_error, &error_size) != 0 ||
            socket_error != 0) {
            return false;
        }

        // Transport peer UID check, not full service authentication.
        struct ucred peer{};
        socklen_t peer_size = sizeof(peer);

        if (::getsockopt(
                fd, SOL_SOCKET, SO_PEERCRED,
                &peer, &peer_size) != 0 ||
            peer_size != sizeof(peer) ||
            peer.uid != 10001) {
            return false;
        }

        if (!transfer(
                fd,
                const_cast<std::uint8_t*>(request.data()),
                request.size(),
                true)) {
            return false;
        }

        if (::shutdown(fd, SHUT_WR) != 0)
            return false;

        std::array<std::uint8_t, 8> response{};

        if (!transfer(
                fd, response.data(), response.size(), false)) {
            return false;
        }

        std::uint8_t decision = 255;

        if (!protocol::decode_response(response, decision))
            return false;

        // Reject trailing response bytes and require EOF.
        if (!wait_for(fd, POLLIN))
            return false;

        std::uint8_t extra{};
        const auto n = ::recv(
            fd, &extra, 1, MSG_DONTWAIT);

        if (n != 0)
            return false;

        return decision ==
            static_cast<std::uint8_t>(RouteDecision::approved);
    }

    [[nodiscard]] bool approve(
        const std::array<std::string, 3>& relays) const
    {
        if (socket_path_.empty() ||
            socket_path_[0] != '/' ||
            socket_path_.size() >= sizeof(sockaddr_un::sun_path)) {
            return false;
        }

        std::array<std::uint8_t, 104> request{};
        request[0] = 'A';
        request[1] = 'G';
        request[2] = 'P';
        request[3] = '1';
        request[4] = 1;
        request[5] = 1;

        for (std::size_t i = 0; i < 3; ++i) {
            const auto& id = relays[i];
            if (id.empty() || id.size() > 31)
                return false;

            for (const unsigned char c : id) {
                if (!((c >= 'a' && c <= 'z') ||
                      (c >= 'A' && c <= 'Z') ||
                      (c >= '0' && c <= '9') ||
                      c == '-' || c == '_')) {
                    return false;
                }
            }

            std::memcpy(request.data() + 8 + i * 32,
                        id.data(), id.size());
        }

        const int fd = ::socket(
            AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);

        if (fd < 0)
            return false;

        struct Guard {
            int fd;
            ~Guard() { ::close(fd); }
        } guard{fd};

        sockaddr_un address{};
        address.sun_family = AF_UNIX;
        std::memcpy(address.sun_path,
                    socket_path_.c_str(),
                    socket_path_.size() + 1);

        const int connected = ::connect(
            fd, reinterpret_cast<sockaddr*>(&address),
            sizeof(address));

        if (connected != 0 && errno != EINPROGRESS)
            return false;

        if (!wait_for(fd, POLLOUT))
            return false;

        int socket_error = 0;
        socklen_t error_size = sizeof(socket_error);

        if (::getsockopt(fd, SOL_SOCKET, SO_ERROR,
                         &socket_error, &error_size) != 0 ||
            socket_error != 0)
            return false;

        // Peer UID alone is not a unique Policy service identity.
        // This is a local transport check, not full authentication.
        struct ucred peer{};
        socklen_t peer_size = sizeof(peer);

        if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED,
                         &peer, &peer_size) != 0 ||
            peer_size != sizeof(peer) ||
            peer.uid != 10001)
            return false;

        if (!transfer(fd, request.data(), request.size(), true))
            return false;

        // Signal the end of the fixed-length request.
        if (::shutdown(fd, SHUT_WR) != 0)
            return false;

        std::array<std::uint8_t, 8> response{};
        if (!transfer(fd, response.data(), response.size(), false))
            return false;

        if (response[0] != 'A' || response[1] != 'G' ||
            response[2] != 'P' || response[3] != 'R' ||
            response[4] != 1 || response[5] != 1 ||
            response[7] != 0)
            return false;

        return response[6] ==
            static_cast<std::uint8_t>(RouteDecision::approved);
    }

private:
    [[nodiscard]] static bool wait_for(int fd, short events)
    {
        pollfd pfd{fd, events, 0};

        for (;;) {
            const int ready = ::poll(&pfd, 1, 1500);
            if (ready < 0 && errno == EINTR)
                continue;
            return ready > 0 &&
                   (pfd.revents & events) != 0 &&
                   (pfd.revents & (POLLERR | POLLNVAL)) == 0;
        }
    }

    [[nodiscard]] static bool transfer(
        int fd, std::uint8_t* data,
        std::size_t length, bool sending)
    {
        std::size_t offset = 0;

        while (offset < length) {
            if (!wait_for(fd, sending ? POLLOUT : POLLIN))
                return false;

            const ssize_t n = sending
                ? ::send(fd, data + offset, length - offset,
                         MSG_DONTWAIT | MSG_NOSIGNAL)
                : ::recv(fd, data + offset, length - offset,
                         MSG_DONTWAIT);

            if (n < 0 && errno == EINTR)
                continue;

            if (n <= 0)
                return false;

            offset += static_cast<std::size_t>(n);
        }

        return true;
    }

    std::string socket_path_;
};

} // namespace aegis::control
