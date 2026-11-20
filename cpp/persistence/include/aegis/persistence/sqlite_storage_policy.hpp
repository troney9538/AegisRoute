#pragma once

#include <filesystem>
#include <optional>
#include <vector>

#include <sys/types.h>

namespace aegis::persistence {

// Explicit deployment-supplied filesystem trust policy.
//
// This structure describes trusted identities and paths.
// It does not independently authenticate configuration,
// validate a mount, or establish race-resistant traversal.
//
// Production configuration must be protected against
// unauthorized modification.
struct SqliteStoragePolicy final {
    // UID expected to own the persistent database file.
    uid_t database_owner;

    // Optional administrative UID explicitly authorized
    // to own selected ancestor directories.
    std::optional<uid_t> trusted_administrator = std::nullopt;

    // Exact ancestor directories where administrative
    // ownership is permitted.
    //
    // An empty list grants no administrative path exceptions.
    std::vector<std::filesystem::path> approved_administrative_paths;
};

} // namespace aegis::persistence
