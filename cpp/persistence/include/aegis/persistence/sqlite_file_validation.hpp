#pragma once

#include <filesystem>
#include <system_error>

#include <sys/stat.h>
#include <sys/types.h>

#include <cerrno>
#include <optional>

namespace aegis::persistence {

// Preliminary validation of an existing SQLite database file.
//
// This does not establish filesystem identity across a later
// open operation. Secure path traversal, ownership validation,
// mount validation, and race resistance remain required.
enum class SqliteFileValidationResult {
    valid,
    missing,
    invalid_type,
    invalid_permissions,
    filesystem_error,
    invalid_owner
};

[[nodiscard]]
inline SqliteFileValidationResult validate_sqlite_file(
    const std::filesystem::path& path,
    std::optional<uid_t> expected_owner = std::nullopt
) noexcept
{
    std::error_code error;

    // symlink_status() inspects the path itself rather than
    // following a symbolic link to its target.
    const auto status = std::filesystem::symlink_status(
        path,
        error
    );

    if (error == std::errc::no_such_file_or_directory) {
        return SqliteFileValidationResult::missing;
    }

    if (error) {
        return SqliteFileValidationResult::filesystem_error;
    }

    if (!std::filesystem::exists(status)) {
        return SqliteFileValidationResult::missing;
    }

    // Reject symbolic links, directories, devices, sockets,
    // and all other non-regular file types.
    if (!std::filesystem::is_regular_file(status)) {
        return SqliteFileValidationResult::invalid_type;
    }

    const auto permissions = status.permissions();

    constexpr auto forbidden =
        std::filesystem::perms::group_all |
        std::filesystem::perms::others_all;

    if ((permissions & forbidden) != std::filesystem::perms::none) {
        return SqliteFileValidationResult::invalid_permissions;
    }

    // Ownership validation is optional for existing callers.
    // Security-sensitive initialization must supply an owner.
    //
    // lstat() inspects the final path without following a
    // symbolic link. This remains a preliminary check and
    // does not prevent path substitution before SQLite opens.
    if (expected_owner.has_value()) {
        struct stat file_info {};

        if (::lstat(path.c_str(), &file_info) != 0) {
            if (errno == ENOENT) {
                return SqliteFileValidationResult::missing;
            }

            return SqliteFileValidationResult::filesystem_error;
        }

        if (!S_ISREG(file_info.st_mode)) {
            return SqliteFileValidationResult::invalid_type;
        }

        if (file_info.st_uid != *expected_owner) {
            return SqliteFileValidationResult::invalid_owner;
        }
    }

    return SqliteFileValidationResult::valid;
}

} // namespace aegis::persistence
