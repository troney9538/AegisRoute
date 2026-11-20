#pragma once

#include <aegis/persistence/sqlite_storage_policy.hpp>

#include <charconv>
#include <cerrno>
#include <cstddef>
#include <filesystem>
#include <limits>
#include <set>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace aegis::persistence {

enum class StoragePolicyConfigResult {
    success,
    invalid_path,
    unsafe_file,
    invalid_content,
    io_error
};

class StoragePolicyFd final {
public:
    explicit StoragePolicyFd(int fd = -1) noexcept : fd_(fd) {}

    ~StoragePolicyFd() {
        if (fd_ >= 0) {
            ::close(fd_);
        }
    }

    StoragePolicyFd(const StoragePolicyFd&) = delete;
    StoragePolicyFd& operator=(const StoragePolicyFd&) = delete;

    StoragePolicyFd(StoragePolicyFd&& other) noexcept
        : fd_(std::exchange(other.fd_, -1)) {}

    StoragePolicyFd& operator=(StoragePolicyFd&& other) noexcept {
        if (this != &other) {
            if (fd_ >= 0) ::close(fd_);
            fd_ = std::exchange(other.fd_, -1);
        }
        return *this;
    }

    int get() const noexcept { return fd_; }

private:
    int fd_;
};

inline bool parse_storage_uid(
    std::string_view value,
    uid_t& output
) noexcept {
    if (value.empty()) return false;

    unsigned long long parsed = 0;

    const auto result = std::from_chars(
        value.data(), value.data() + value.size(), parsed
    );

    if (result.ec != std::errc{} ||
        result.ptr != value.data() + value.size() ||
        parsed > std::numeric_limits<uid_t>::max()) {
        return false;
    }

    output = static_cast<uid_t>(parsed);
    return true;
}

inline bool valid_policy_path(
    const std::filesystem::path& path
) {
    if (!path.is_absolute() || path == "/") return false;

    for (const auto& part : path) {
        if (part == "." || part == ".." || part.empty()) {
            return false;
        }
    }

    return path.lexically_normal() == path;
}

inline StoragePolicyConfigResult parse_storage_policy_content(
    std::string_view content,
    SqliteStoragePolicy& output
) {
    namespace fs = std::filesystem;

    constexpr std::size_t max_content = 16384;
    if (content.size() > max_content ||
        content.find('\0') != std::string_view::npos) {
        return StoragePolicyConfigResult::invalid_content;
    }

    SqliteStoragePolicy candidate{};
    bool owner_seen = false;
    bool administrator_seen = false;
    std::set<fs::path> approved_seen;

    std::size_t position = 0;

    while (position < content.size()) {
        const auto end = content.find('\n', position);

        const auto line = content.substr(
            position,
            end == std::string_view::npos
                ? content.size() - position
                : end - position
        );

        if (line.size() > 1024) {
            return StoragePolicyConfigResult::invalid_content;
        }

        if (!line.empty() && line.front() != '#') {
            const auto separator = line.find('=');

            if (separator == std::string_view::npos ||
                separator == 0 ||
                separator + 1 == line.size()) {
                return StoragePolicyConfigResult::invalid_content;
            }

            const auto key = line.substr(0, separator);
            const auto value = line.substr(separator + 1);

            if (key == "database_owner_uid") {
                if (owner_seen ||
                    !parse_storage_uid(
                        value, candidate.database_owner)) {
                    return StoragePolicyConfigResult::invalid_content;
                }
                owner_seen = true;
            }
            else if (key == "trusted_administrator_uid") {
                uid_t administrator{};

                if (administrator_seen ||
                    !parse_storage_uid(value, administrator)) {
                    return StoragePolicyConfigResult::invalid_content;
                }

                candidate.trusted_administrator = administrator;
                administrator_seen = true;
            }
            else if (key == "approved_administrative_path") {
                const fs::path approved{std::string(value)};

                if (!valid_policy_path(approved) ||
                    !approved_seen.insert(approved).second) {
                    return StoragePolicyConfigResult::invalid_content;
                }

                candidate.approved_administrative_paths.push_back(
                    approved
                );
            }
            else {
                return StoragePolicyConfigResult::invalid_content;
            }
        }

        if (end == std::string_view::npos) break;
        position = end + 1;
    }

    if (!owner_seen ||
        candidate.database_owner != ::geteuid() ||
        (!administrator_seen &&
         !candidate.approved_administrative_paths.empty())) {
        return StoragePolicyConfigResult::invalid_content;
    }

    output = std::move(candidate);
    return StoragePolicyConfigResult::success;
}

inline StoragePolicyConfigResult load_storage_policy_config(
    const std::filesystem::path& config_path,
    SqliteStoragePolicy& output
) {
    namespace fs = std::filesystem;

    if (!valid_policy_path(config_path)) {
        return StoragePolicyConfigResult::invalid_path;
    }

    StoragePolicyFd directory(
        ::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC)
    );

    if (directory.get() < 0) {
        return StoragePolicyConfigResult::io_error;
    }

    struct stat info {};

    if (::fstat(directory.get(), &info) != 0) {
        return StoragePolicyConfigResult::io_error;
    }

    if (!S_ISDIR(info.st_mode) ||
        info.st_uid != 0 ||
        (info.st_mode & (S_IWGRP | S_IWOTH))) {
        return StoragePolicyConfigResult::unsafe_file;
    }

    const auto parent = config_path.parent_path();

    for (const auto& component : parent.relative_path()) {
        const std::string name = component.string();

        StoragePolicyFd next(
            ::openat(
                directory.get(),
                name.c_str(),
                O_RDONLY | O_DIRECTORY |
                O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK
            )
        );

        if (next.get() < 0) {
            return StoragePolicyConfigResult::io_error;
        }

        if (::fstat(next.get(), &info) != 0) {
            return StoragePolicyConfigResult::io_error;
        }

        if (!S_ISDIR(info.st_mode) ||
            info.st_uid != 0 ||
            (info.st_mode & (S_IWGRP | S_IWOTH))) {
            return StoragePolicyConfigResult::unsafe_file;
        }

        directory = std::move(next);
    }

    const std::string filename =
        config_path.filename().string();

    StoragePolicyFd file(
        ::openat(
            directory.get(),
            filename.c_str(),
            O_RDONLY | O_NOFOLLOW |
            O_CLOEXEC | O_NONBLOCK
        )
    );

    if (file.get() < 0) {
        return StoragePolicyConfigResult::io_error;
    }

    if (::fstat(file.get(), &info) != 0) {
        return StoragePolicyConfigResult::io_error;
    }

    if (!S_ISREG(info.st_mode) ||
        info.st_uid != 0 ||
        info.st_nlink != 1 ||
        (info.st_mode & (S_IWGRP | S_IWOTH))) {
        return StoragePolicyConfigResult::unsafe_file;
    }

    constexpr std::size_t max_content = 16384;

    if (info.st_size < 0 ||
        static_cast<unsigned long long>(info.st_size) >
            max_content) {
        return StoragePolicyConfigResult::invalid_content;
    }

    std::string content;
    char buffer[4096];

    for (;;) {
        const ssize_t count =
            ::read(file.get(), buffer, sizeof(buffer));

        if (count < 0) {
            if (errno == EINTR) continue;
            return StoragePolicyConfigResult::io_error;
        }

        if (count == 0) break;

        if (content.size() +
                static_cast<std::size_t>(count) > max_content) {
            return StoragePolicyConfigResult::invalid_content;
        }

        content.append(buffer, static_cast<std::size_t>(count));
    }

    return parse_storage_policy_content(content, output);
}

} // namespace aegis::persistence
