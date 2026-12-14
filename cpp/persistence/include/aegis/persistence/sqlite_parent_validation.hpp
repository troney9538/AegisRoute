#pragma once

#include <filesystem>
#include <optional>
#include <span>
#include <system_error>

#include <sys/stat.h>
#include <sys/types.h>

#include <unistd.h>

namespace aegis::persistence {

enum class SqliteParentValidationResult {
    valid,
    invalid_path,
    invalid_type,
    invalid_owner,
    invalid_permissions,
    filesystem_error
};

// Preliminary validation only.
//
// Each existing parent directory must:
// - Be a real directory, not a symbolic link.
// - Be owned by root or the expected process UID.
// - Alternatively, have an explicitly trusted owner at an
//   explicitly approved directory path.
// - Not be writable by group or others.
//
// Approved administrative paths must be supplied by trusted
// deployment configuration, never discovered automatically.
//
// This policy does not protect against compromise of an
// administrative account that controls a writable ancestor.
//
// This does not establish race-resistant path traversal.
[[nodiscard]]
inline SqliteParentValidationResult validate_sqlite_parents(
    const std::filesystem::path& database_path,
    uid_t expected_owner,
    std::optional<uid_t> trusted_administrator = std::nullopt,
    std::span<const std::filesystem::path> approved_paths = {}
) noexcept
{
    namespace fs = std::filesystem;

    if (!database_path.is_absolute()) {
        return SqliteParentValidationResult::invalid_path;
    }

    const fs::path parent = database_path.parent_path();

    if (parent.empty()) {
        return SqliteParentValidationResult::invalid_path;
    }

    fs::path current = database_path.root_path();

    for (const auto& component : parent.relative_path()) {
        if (component == "." || component == "..") {
            return SqliteParentValidationResult::invalid_path;
        }

        current /= component;

        struct stat info {};

        if (::lstat(current.c_str(), &info) != 0) {
            return SqliteParentValidationResult::filesystem_error;
        }

        if (!S_ISDIR(info.st_mode)) {
            return SqliteParentValidationResult::invalid_type;
        }

        bool approved_administrative_path = false;

        if (
            trusted_administrator.has_value() &&
            info.st_uid == *trusted_administrator
        ) {
            for (const auto& approved : approved_paths) {
                if (current == approved) {
                    approved_administrative_path = true;
                    break;
                }
            }
        }

        const bool trusted_owner =
            info.st_uid == static_cast<uid_t>(0) ||
            info.st_uid == expected_owner ||
            approved_administrative_path;

        if (!trusted_owner) {
            return SqliteParentValidationResult::invalid_owner;
        }

        if ((info.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
            return SqliteParentValidationResult::invalid_permissions;
        }
    }

    return SqliteParentValidationResult::valid;
}

} // namespace aegis::persistence
