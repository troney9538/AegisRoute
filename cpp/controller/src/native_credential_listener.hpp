#pragma once
#include <aegis/control/native_selected_credentials.hpp>
#include <filesystem>
#include <sys/stat.h>
#include <sys/un.h>
#include <fcntl.h>
#include <cstring>
#include <optional>

namespace aegis::controller {

// Single-controller event-loop listener. Filesystem provisioning belongs to
// the administrator; this class never creates directories or removes an
// existing socket to force startup. Each transaction has a five-second bound.
class NativeCredentialListener final {
public:
    explicit NativeCredentialListener(control::NativeControllerSessions& sessions)
        : handler_([&sessions](int fd) {
            return control::serve_selected_native_credentials(fd, sessions);
        }) {}
    explicit NativeCredentialListener(std::function<bool(int)> handler)
        : handler_(std::move(handler)) {}
    NativeCredentialListener(const NativeCredentialListener&) = delete;
    NativeCredentialListener& operator=(const NativeCredentialListener&) = delete;
    ~NativeCredentialListener() {
        if (fd_ >= 0) ::close(fd_);
        struct stat current{};
        if (bound_ && ::lstat(path_.c_str(), &current) == 0 &&
            S_ISSOCK(current.st_mode) && current.st_dev == device_ && current.st_ino == inode_)
            (void)::unlink(path_.c_str());
    }
    [[nodiscard]] bool initialize(const std::filesystem::path& path,
            std::optional<gid_t> client_group = std::nullopt) {
        try {
            if (!handler_ || fd_ >= 0 || !path.is_absolute() || path.lexically_normal() != path)
                return false;
            const auto text = path.string();
            sockaddr_un address{}; address.sun_family = AF_UNIX;
            if (text.size() >= sizeof(address.sun_path)) return false;
            const auto parent = path.parent_path();
            if (std::filesystem::canonical(parent) != parent) return false;
            struct stat info{};
            if (::lstat(parent.c_str(), &info) != 0 || !S_ISDIR(info.st_mode) ||
                info.st_uid != ::geteuid())
                return false;
            if (client_group) {
                // Admin-provisioned setgid parent supplies the socket group.
                // Clients may traverse, but cannot list or alter the directory.
                if (*client_group == 0 || *client_group == static_cast<gid_t>(-1) ||
                    info.st_gid != *client_group || (info.st_mode & 07777) != 02710)
                    return false;
            } else if ((info.st_mode & 07777) != 0700) {
                return false;
            }
            if (::lstat(path.c_str(), &info) == 0 || errno != ENOENT) return false;
            fd_ = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
            if (fd_ < 0) return false;
            std::memcpy(address.sun_path, text.c_str(), text.size() + 1);
            // Parent is private before bind; chmod protects the socket before listen.
            if (::bind(fd_, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0)
                return false;
            path_ = path;
            if (::lstat(path.c_str(), &info) != 0 || !S_ISSOCK(info.st_mode)) return false;
            device_ = info.st_dev; inode_ = info.st_ino; bound_ = true;
            if (client_group && info.st_gid != *client_group) return false;
            return ::chmod(path.c_str(), client_group ? 0660 : 0600) == 0 &&
                   ::listen(fd_, 16) == 0;
        } catch (...) { return false; }
    }
    [[nodiscard]] bool poll_once(int milliseconds) {
        if (fd_ < 0 || milliseconds < 0 || milliseconds > 1000) return false;
        pollfd p{fd_, POLLIN, 0};
        const int ready = ::poll(&p, 1, milliseconds);
        if (ready < 0) return errno == EINTR;
        if (ready == 0) return true;
        if ((p.revents & (POLLERR | POLLNVAL | POLLHUP)) != 0) return false;
        if (!(p.revents & POLLIN)) return true;
        const int connection = ::accept4(fd_, nullptr, nullptr, SOCK_CLOEXEC);
        if (connection < 0)
            return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
        try { (void)handler_(connection); }
        catch (...) { (void)::shutdown(connection, SHUT_RDWR); }
        ::close(connection);
        // Rejected clients do not terminate the Controller event loop.
        return true;
    }
private:
    std::function<bool(int)> handler_;
    int fd_{-1}; bool bound_{false};
    std::filesystem::path path_;
    dev_t device_{}; ino_t inode_{};
};
} // namespace aegis::controller
