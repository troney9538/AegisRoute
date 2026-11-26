#pragma once

#include <aegis/crypto/hybrid_signature.hpp>

#include <cstdint>
#include <set>
#include <string>
#include <string_view>

struct sqlite3;

namespace aegis::persistence {

struct TrustedReporterCredentialV3 {
    std::string reporter_id;
    std::uint64_t version{0};
    std::uint64_t not_before_ms{0};
    std::uint64_t not_after_ms{0};
    crypto::HybridPublicKeys public_keys{};
    std::set<std::string> authorized_relays;
};

enum class TrustedReporterStoreResultV3 {
    applied,
    rejected,
    storage_error
};

// Requires an exclusively managed, validated V3 SQLite connection.
// The caller must independently authorize credential administration.
// This object borrows the connection; it does not own it.
class SqliteTrustedReporterStoreV3 final {
public:
    explicit SqliteTrustedReporterStoreV3(
        sqlite3* database) noexcept
        : database_(database) {}

    SqliteTrustedReporterStoreV3(
        const SqliteTrustedReporterStoreV3&) = delete;

    SqliteTrustedReporterStoreV3& operator=(
        const SqliteTrustedReporterStoreV3&) = delete;

    [[nodiscard]]
    TrustedReporterStoreResultV3 install(
        const TrustedReporterCredentialV3& credential);

    [[nodiscard]]
    TrustedReporterStoreResultV3 revoke(
        std::string_view reporter_id,
        std::uint64_t revoked_at_ms);

    // Returns false on rejection or storage failure.
    // Output is always cleared before resolution.
    [[nodiscard]]
    bool resolve(
        std::string_view reporter_id,
        std::string_view relay_id,
        std::uint64_t now_ms,
        crypto::HybridPublicKeys& output) const;

private:
    sqlite3* database_{nullptr};
    mutable bool quarantined_{false};
};

} // namespace aegis::persistence
