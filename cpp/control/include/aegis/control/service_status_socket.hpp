#pragma once

#include <aegis/control/route_evaluation_service.hpp>
#include <aegis/control/route_protocol_v2.hpp>
#include <aegis/control/reserve_route_policy.hpp>

#include <array>
#include <algorithm>
#include <chrono>
#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <functional>
#include <string>
#include <vector>
#include <utility>

#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

namespace aegis::control {

inline bool serve_status_socket(
    const std::string& path,
    volatile std::sig_atomic_t& running,
    const RouteEvaluationService* route_service = nullptr,
    const std::function<std::uint8_t(int)>& receive_inventory = {},
    const std::function<std::uint8_t(int)>& receive_health = {},
    const std::function<bool(
        const RouteCandidate&, std::size_t, std::vector<std::uint8_t>&)>&
        issue_lab_grant = {},
    const std::function<std::optional<ReserveAuthorizationWindow>()>&
        read_reserve_window = {})
{
    if (path.empty() || path.front() != '/' ||
        path.size() >= sizeof(sockaddr_un::sun_path)) {
        std::cerr << "Invalid service socket path\n";
        return false;
    }

    const int listener = ::socket(
        AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);

    if (listener < 0)
        return false;

    struct Guard {
        int fd;
        ~Guard() { ::close(fd); }
    } guard{listener};

    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path, path.c_str(), path.size() + 1);

    // Never remove an existing socket or filesystem entry.
    struct stat existing{};
    if (::lstat(path.c_str(), &existing) == 0) {
        std::cerr << "Service socket path already exists\n";
        return false;
    }
    if (errno != ENOENT)
        return false;

    const mode_t old_mask = ::umask(0077);
    const int bound = ::bind(
        listener, reinterpret_cast<sockaddr*>(&address),
        sizeof(address));
    ::umask(old_mask);

    if (bound != 0)
        return false;

    struct stat owned{};
    if (::lstat(path.c_str(), &owned) != 0 ||
        !S_ISSOCK(owned.st_mode)) {
        return false;
    }

    const auto cleanup = [&]() {
        struct stat current{};
        if (::lstat(path.c_str(), &current) == 0 &&
            S_ISSOCK(current.st_mode) &&
            current.st_dev == owned.st_dev &&
            current.st_ino == owned.st_ino) {
            ::unlink(path.c_str());
        }
    };

    if (::listen(listener, 8) != 0) {
        cleanup();
        return false;
    }

    constexpr std::array<std::uint8_t, 8> request{
        'A','G','S','1',1,1,0,0
    };
    constexpr std::array<std::uint8_t, 8> response{
        'A','G','R','S',1,1,0,0
    };

    constexpr std::array<std::uint8_t, 8> route_request_magic{
        'A','G','P','1',1,1,0,0
    };

    std::cout << "Status socket: " << path << '\n'
              << "Route evaluator: "
              << (route_service != nullptr ? "attached" : "disabled")
              << '\n' << std::flush;

    while (running != 0) {
        pollfd pfd{listener, POLLIN, 0};
        const int ready = ::poll(&pfd, 1, 500);

        if (ready < 0) {
            if (errno == EINTR)
                continue;
            break;
        }

        if (ready == 0)
            continue;

        if ((pfd.revents & POLLIN) == 0)
            continue;

        const int client = ::accept4(
            listener, nullptr, nullptr,
            SOCK_CLOEXEC | SOCK_NONBLOCK);

        if (client < 0)
            continue;

        struct ucred peer{};
        socklen_t peer_length = sizeof(peer);

        const bool authorized =
            ::getsockopt(client, SOL_SOCKET, SO_PEERCRED,
                         &peer, &peer_length) == 0 &&
            peer_length == sizeof(peer) &&
            peer.uid == 10001;

        if (authorized) {
            // Bounded nonblocking transport. EOF is mandatory after
            // the exact request length, before route evaluation.
            const auto read_exact = [&](std::uint8_t* data,
                                        std::size_t length) -> bool {
                std::size_t offset = 0;
                while (offset < length && running != 0) {
                    pollfd pfd{client, POLLIN, 0};
                    const int ready = ::poll(&pfd, 1, 1000);
                    if (ready < 0 && errno == EINTR)
                        continue;
                    if (ready <= 0 ||
                        (pfd.revents & (POLLERR | POLLNVAL)))
                        return false;

                    const auto n = ::recv(
                        client, data + offset, length - offset,
                        MSG_DONTWAIT);

                    if (n < 0 &&
                        (errno == EINTR || errno == EAGAIN ||
                         errno == EWOULDBLOCK))
                        continue;
                    if (n <= 0)
                        return false;
                    offset += static_cast<std::size_t>(n);
                }
                return offset == length;
            };

            const auto require_eof = [&]() -> bool {
                while (running != 0) {
                    pollfd pfd{client, POLLIN, 0};
                    const int ready = ::poll(&pfd, 1, 1000);
                    if (ready < 0 && errno == EINTR)
                        continue;
                    if (ready <= 0 ||
                        (pfd.revents & (POLLERR | POLLNVAL)))
                        return false;

                    std::uint8_t extra{};
                    const auto n = ::recv(
                        client, &extra, 1, MSG_DONTWAIT);

                    if (n == 0)
                        return true;
                    if (n < 0 &&
                        (errno == EINTR || errno == EAGAIN ||
                         errno == EWOULDBLOCK))
                        continue;
                    return false;
                }
                return false;
            };

            const auto send_exact = [&](const std::uint8_t* data,
                                        std::size_t length) -> bool {
                std::size_t offset = 0;
                while (offset < length && running != 0) {
                    pollfd pfd{client, POLLOUT, 0};
                    const int ready = ::poll(&pfd, 1, 1000);
                    if (ready < 0 && errno == EINTR)
                        continue;
                    if (ready <= 0 ||
                        (pfd.revents & (POLLERR | POLLNVAL)))
                        return false;

                    const auto n = ::send(
                        client, data + offset, length - offset,
                        MSG_DONTWAIT | MSG_NOSIGNAL);

                    if (n < 0 &&
                        (errno == EINTR || errno == EAGAIN ||
                         errno == EWOULDBLOCK))
                        continue;
                    if (n <= 0)
                        return false;
                    offset += static_cast<std::size_t>(n);
                }
                return offset == length;
            };

            std::array<std::uint8_t, 8> input{};

            if (read_exact(input.data(), input.size())) {
                constexpr std::array<std::uint8_t, 8> inventory_request{
                    'A', 'G', 'I', '1', 1, 1, 0, 0
                };
                constexpr std::array<std::uint8_t, 8> health_request{
                    'A', 'G', 'H', '3', 3, 1, 0, 0
                };
                if (receive_health && input == health_request) {
                    const auto result = receive_health(client);
                    (void)send_exact(&result, 1);
                    ::close(client);
                    continue;
                }
                if (receive_inventory && input == inventory_request) {
                    const auto result = receive_inventory(client);
                    (void)send_exact(&result, 1);
                    ::close(client);
                    continue;
                }

                if (input == reserve_route_request) {
                    std::array<std::uint8_t, 8> generation_bytes{};
                    std::array<std::uint8_t, protocol::header_size> route_header{};
                    if (read_exact(generation_bytes.data(), generation_bytes.size()) &&
                        read_exact(route_header.data(), route_header.size())) {
                        const std::size_t count = route_header[6];
                        if (count >= protocol::minimum_hops && count <= protocol::maximum_hops) {
                            std::vector<std::uint8_t> wire(route_header.begin(), route_header.end());
                            wire.resize(route_header.size() + count * protocol::relay_slot_size);
                            protocol::DecodedRoute decoded{};
                            if (read_exact(wire.data() + route_header.size(),
                                           count * protocol::relay_slot_size) &&
                                require_eof() && protocol::decode_request(wire, decoded)) {
                                std::optional<ReserveRouteApproval> approval;
                                if (route_service && read_reserve_window) {
                                    std::uint64_t generation{};
                                    for (const auto byte : generation_bytes)
                                        generation = (generation << 8) | byte;
                                    const auto window = read_reserve_window();
                                    const auto seconds = std::chrono::duration_cast<std::chrono::seconds>(
                                        std::chrono::system_clock::now().time_since_epoch()).count();
                                    if (window && seconds > 0) {
                                        approval = evaluate_reserve_route(
                                            *route_service, RouteCandidate{std::move(decoded.relay_ids)},
                                            generation, *window, static_cast<std::uint64_t>(seconds),
                                            std::chrono::steady_clock::now(), std::chrono::seconds(30));
                                    }
                                }
                                const auto reply = encode_reserve_route_reply(approval);
                                (void)send_exact(reply.data(), reply.size());
                            }
                        }
                    }
                    ::close(client);
                    continue;
                }

                // AGG1 carries a hop index followed by one complete AGP2
                // route request. The issuer supplies the configured binding.
                if (issue_lab_grant &&
                    input[0] == 'A' && input[1] == 'G' &&
                    input[2] == 'G' && input[3] == '1' &&
                    input[4] == 1 && input[5] == 1 && input[7] == 0) {
                    std::array<std::uint8_t, 8> route_header{};
                    if (read_exact(route_header.data(), route_header.size()) &&
                        (route_header[6] == 3 || route_header[6] == 4)) {
                        const std::size_t count = route_header[6];
                        const std::size_t hop = input[6];
                        std::vector<std::uint8_t> wire(
                            route_header.begin(), route_header.end());
                        wire.resize(route_header.size() + count * 32);

                        protocol::DecodedRoute decoded{};
                        if (read_exact(wire.data() + route_header.size(), count * 32) &&
                            require_eof() && protocol::decode_request(wire, decoded)) {
                            constexpr std::size_t max_grant_size = 8192;
                            std::vector<std::uint8_t> grant{};
                            RouteCandidate candidate{};
                            candidate.relay_ids = decoded.relay_ids;
                            const bool issued = hop < count - 1 &&
                                issue_lab_grant(candidate, hop, grant) &&
                                !grant.empty() && grant.size() <= max_grant_size;
                            const auto size = issued ? grant.size() : 0;
                            const std::array<std::uint8_t, 8> reply{
                                'A', 'G', 'G', 'R', 1,
                                static_cast<std::uint8_t>(issued ? 0 : 1),
                                static_cast<std::uint8_t>(size >> 8),
                                static_cast<std::uint8_t>(size & 0xff)
                            };
                            if (send_exact(reply.data(), reply.size()) && issued)
                                (void)send_exact(grant.data(), grant.size());
                        }
                    }
                    ::close(client);
                    continue;
                }

                const bool status_request =
                    input == request;

                const bool agp1 =
                    input == route_request_magic;

                const bool agp2 =
                    input[0] == 'A' &&
                    input[1] == 'G' &&
                    input[2] == 'P' &&
                    input[3] == '2' &&
                    input[4] == 2 &&
                    input[5] == 1 &&
                    input[7] == 0 &&
                    (input[6] == 3 || input[6] == 4);

                if (status_request) {
                    // Preserve the legacy status protocol.
                    if (require_eof())
                        (void)send_exact(
                            response.data(), response.size());
                } else if ((agp1 || agp2) &&
                           route_service != nullptr) {
                    const std::size_t count =
                        agp1 ? 3 :
                        static_cast<std::size_t>(input[6]);

                    std::vector<std::uint8_t> wire(
                        8 + count * 32, 0);

                    std::copy(
                        input.begin(), input.end(),
                        wire.begin());

                    std::uint8_t decision = 255;

                    if (read_exact(wire.data() + 8,
                                   count * 32) &&
                        require_eof()) {
                        RouteCandidate candidate{};
                        bool valid = true;

                        if (agp2) {
                            protocol::DecodedRoute decoded{};
                            valid = protocol::decode_request(
                                wire, decoded);
                            if (valid)
                                candidate.relay_ids =
                                    std::move(decoded.relay_ids);
                        } else {
                            // Preserve AGP1's original relay-slot
                            // encoding and route-policy behavior.
                            for (std::size_t i = 0;
                                 i < count; ++i) {
                                const auto begin =
                                    wire.begin() +
                                    static_cast<std::ptrdiff_t>(
                                        8 + i * 32);
                                const auto finish = begin + 32;
                                const auto zero = std::find(
                                    begin, finish,
                                    std::uint8_t{0});

                                if (zero == begin ||
                                    zero == finish ||
                                    !std::all_of(
                                        zero, finish,
                                        [](std::uint8_t c) {
                                            return c == 0;
                                        })) {
                                    valid = false;
                                    break;
                                }

                                std::string id(
                                    begin, zero);

                                if (!protocol::valid_relay_id(id)) {
                                    valid = false;
                                    break;
                                }

                                candidate.relay_ids.push_back(
                                    std::move(id));
                            }
                        }

                        if (valid) {
                            const auto evaluation =
                                route_service->evaluate(
                                    candidate,
                                    std::chrono::steady_clock::now(),
                                    std::chrono::seconds(30),
                                    RouteOperatingMode::normal);

                            decision =
                                static_cast<std::uint8_t>(
                                    evaluation.decision);
                        }

                        const std::array<std::uint8_t, 8> reply{
                            'A','G','P','R',
                            static_cast<std::uint8_t>(
                                agp2 ? 2 : 1),
                            1, decision, 0
                        };

                        (void)send_exact(
                            reply.data(), reply.size());
                    }
                    // Incomplete/oversized requests receive no
                    // approval response and the socket closes.
                }
            }
        }

        ::close(client);
    }

    cleanup();
    return true;
}

} // namespace aegis::control
