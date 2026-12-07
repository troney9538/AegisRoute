#pragma once

#include "native_trust_receiver.hpp"

#include <algorithm>
#include <charconv>
#include <cstdlib>
#include <memory>
#include <limits>

namespace aegis::relay {

class NativeTrustRuntime final {
public:
    NativeTrustRuntime() = default;

    NativeTrustRuntime(const NativeTrustRuntime&) = delete;
    NativeTrustRuntime& operator=(
        const NativeTrustRuntime&) = delete;

    ~NativeTrustRuntime()
    {
        receiver_.reset();
        replay_.reset();

        if (database_)
            sqlite3_close(database_);
    }

    [[nodiscard]] bool initialize(
        std::string_view relay_id,
        std::string_view instance_id)
    {
        if (receiver_ || database_ ||
            relay_id.empty() || instance_id.empty())
            return false;

        const char* pin =
            std::getenv("AEGIS_NATIVE_TRUST_AUTHORITY_PIN");

        const char* snapshot =
            std::getenv("AEGIS_NATIVE_TRUST_SNAPSHOT");

        const char* database =
            std::getenv("AEGIS_NATIVE_TRUST_REPLAY_DATABASE");

        const char* generation =
            std::getenv("AEGIS_NATIVE_TRUST_GENERATION");

        if (!pin || !snapshot || !database ||
            !generation ||
            pin[0] != '/' ||
            snapshot[0] != '/' ||
            database[0] != '/')
            return false;

        std::uint64_t inventory_generation{};

        const std::string_view text{generation};

        const auto parsed = std::from_chars(
            text.data(),
            text.data() + text.size(),
            inventory_generation);

        if (parsed.ec != std::errc{} ||
            parsed.ptr != text.data() + text.size() ||
            inventory_generation == 0)
            return false;

        std::optional<uid_t> publisher_uid;
        if (const char* configured_publisher=std::getenv("AEGIS_NATIVE_TRUST_PUBLISHER_UID")) {
            const std::string_view publisher_text{configured_publisher};
            std::uint64_t value{};
            const auto publisher=std::from_chars(publisher_text.data(),publisher_text.data()+publisher_text.size(),value);
            if (publisher.ec!=std::errc{} || publisher.ptr!=publisher_text.data()+publisher_text.size() ||
                value==0 || value>=std::numeric_limits<uid_t>::max()) return false;
            publisher_uid=static_cast<uid_t>(value);
        }

        crypto::HybridPublicKeys authority{};

        if (!load_authority(pin, authority))
            return false;

        if (!protected_database(database))
            return false;

        if (sqlite3_open_v2(
                database,
                &database_,
                SQLITE_OPEN_READWRITE |
                SQLITE_OPEN_NOFOLLOW,
                nullptr) != SQLITE_OK)
            return false;

        if (sqlite3_busy_timeout(database_, 5000)
                != SQLITE_OK)
            return false;

        if (!validate_identity(relay_id, instance_id))
            return false;

        if (sqlite3_exec(
                database_,
                "PRAGMA synchronous=FULL;",
                nullptr, nullptr, nullptr) != SQLITE_OK)
            return false;

        replay_ =
            std::make_unique<NativeTrustReplay>(
                database_);

        receiver_ =
            std::make_unique<NativeTrustReceiver>(
                authority,
                std::string(relay_id),
                std::string(instance_id),
                inventory_generation,
                snapshot,
                *replay_,
                publisher_uid);

        const auto seconds =
            std::chrono::duration_cast<
                std::chrono::seconds>(
                std::chrono::system_clock::now()
                    .time_since_epoch()).count();

        return seconds > 0 &&
            receiver_->refresh(
                static_cast<std::uint64_t>(seconds));
    }

    [[nodiscard]]
    std::optional<control::NativeResolvedCredential>
    resolve(std::string_view identity)
    {
        if (!receiver_ ||
            !replay_ ||
            replay_->quarantined())
            return std::nullopt;

        return receiver_->resolve(identity);
    }

    [[nodiscard]]
    std::optional<control::NativeTerminalTrustContext>
    resolve_boundary(
        control::ExtensionGrantDirection direction,
        control::NativeBoundaryAddressFamily family)
    {
        if (!receiver_ ||
            !replay_ ||
            replay_->quarantined()) {
            return std::nullopt;
        }

        return receiver_->resolve_boundary(
            direction, family);
    }

    [[nodiscard]]
    std::optional<control::NativeResolvedBoundaryCredential>
    resolve_authenticated_boundary(
        control::ExtensionGrantDirection direction,
        control::NativeBoundaryAddressFamily family)
    {
        if (!receiver_ ||
            !replay_ ||
            replay_->quarantined()) {
            return std::nullopt;
        }

        return receiver_->resolve_authenticated_boundary(
            direction, family);
    }

private:
    static bool load_authority(
        const char* path,
        crypto::HybridPublicKeys& authority)
    {
        const int fd = ::open(
            path,
            O_RDONLY | O_NOFOLLOW |
            O_NONBLOCK | O_CLOEXEC);

        if (fd < 0)
            return false;

        struct Descriptor {
            int fd;
            ~Descriptor() { ::close(fd); }
        } descriptor{fd};

        const auto size =
            authority.ed25519.size() +
            authority.ml_dsa_65.size();

        struct stat info{};

        if (::fstat(fd, &info) != 0 ||
            !S_ISREG(info.st_mode) ||
            info.st_nlink != 1 ||
            (info.st_uid != 0 &&
             info.st_uid != ::geteuid()) ||
            (info.st_mode & 0022) != 0 ||
            info.st_size !=
                static_cast<off_t>(size))
            return false;

        std::vector<std::uint8_t> bytes(size);

        std::size_t offset{};

        while (offset < size) {
            const auto count = ::read(
                fd,
                bytes.data() + offset,
                size - offset);

            if (count < 0 && errno == EINTR)
                continue;

            if (count <= 0)
                return false;

            offset +=
                static_cast<std::size_t>(count);
        }

        std::uint8_t extra{};
        ssize_t count{};

        do {
            count = ::read(fd, &extra, 1);
        } while (count < 0 && errno == EINTR);

        if (count != 0)
            return false;

        std::copy_n(
            bytes.begin(),
            authority.ed25519.size(),
            authority.ed25519.begin());

        std::copy(
            bytes.begin() +
                authority.ed25519.size(),
            bytes.end(),
            authority.ml_dsa_65.begin());

        return true;
    }

    static bool protected_database(
        const std::filesystem::path& path)
    {
        struct stat file{};
        struct stat parent{};

        if (::lstat(path.c_str(), &file) != 0 ||
            !S_ISREG(file.st_mode) ||
            file.st_uid != ::geteuid() ||
            file.st_nlink != 1 ||
            (file.st_mode & 0777) != 0600)
            return false;

        if (::lstat(
                path.parent_path().c_str(),
                &parent) != 0 ||
            !S_ISDIR(parent.st_mode) ||
            parent.st_uid != ::geteuid() ||
            (parent.st_mode & 0777) != 0700)
            return false;

        return true;
    }

    bool validate_identity(
        std::string_view relay_id,
        std::string_view instance_id)
    {
        sqlite3_stmt* statement{};

        constexpr auto sql =
            "SELECT relay_id,instance_id "
            "FROM native_trust_identity WHERE id=1";

        if (sqlite3_prepare_v2(
                database_, sql, -1,
                &statement, nullptr) != SQLITE_OK) {
            sqlite3_finalize(statement);
            return false;
        }

        bool valid = false;

        if (sqlite3_step(statement) == SQLITE_ROW) {
            const auto* relay =
                sqlite3_column_text(statement, 0);

            const auto* instance =
                sqlite3_column_text(statement, 1);

            valid =
                relay && instance &&
                relay_id ==
                    reinterpret_cast<const char*>(relay) &&
                instance_id ==
                    reinterpret_cast<const char*>(instance) &&
                sqlite3_step(statement) == SQLITE_DONE;
        }

        const int result =
            sqlite3_finalize(statement);

        return valid && result == SQLITE_OK;
    }

    sqlite3* database_{};

    std::unique_ptr<NativeTrustReplay> replay_{};

    std::unique_ptr<NativeTrustReceiver> receiver_{};
};

} // namespace aegis::relay
