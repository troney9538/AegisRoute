#pragma once

#include <string_view>

namespace aegis::persistence {

// Preliminary lexical validation of a SQLite database path.
//
// This does not verify filesystem identity, mount state,
// symlinks, permissions, or approved persistent storage.
//
// The future connection manager must perform those checks
// before opening security-sensitive database state.
//
// SQLite URI interpretation must also be disabled explicitly
// through the connection-opening flags.
[[nodiscard]]
constexpr bool is_valid_sqlite_database_path(
    std::string_view path
) noexcept
{
    if (path.empty()) {
        return false;
    }

    // Require an absolute filesystem path.
    if (path.front() != '/') {
        return false;
    }

    // Reject embedded NUL bytes.
    if (path.find('\0') != std::string_view::npos) {
        return false;
    }

    // Reject the filesystem root as a database filename.
    if (path == "/") {
        return false;
    }

    // Reject trailing directory separators.
    if (path.back() == '/') {
        return false;
    }

    // Reject empty, current-directory, and parent-directory
    // components to avoid ambiguous path normalization.
    std::size_t start = 1;

    while (start < path.size()) {
        const auto end = path.find('/', start);

        const auto component = path.substr(
            start,
            end == std::string_view::npos
                ? std::string_view::npos
                : end - start
        );

        if (
            component.empty() ||
            component == "." ||
            component == ".."
        ) {
            return false;
        }

        if (end == std::string_view::npos) {
            break;
        }

        start = end + 1;
    }

    return true;
}

} // namespace aegis::persistence
