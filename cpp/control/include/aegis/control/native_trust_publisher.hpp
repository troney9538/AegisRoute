#pragma once

#include <aegis/control/native_trust_wire.hpp>

#include <cerrno>
#include <cstdlib>
#include <filesystem>
#include <string>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace aegis::control {

class NativeTrustPublisher final {
public:
    NativeTrustPublisher(
        const crypto::HybridPublicKeys& authority,
        std::string relay_id,
        std::string instance_id,
        std::uint64_t generation,
        std::filesystem::path destination,
        bool public_records = false)
        : authority_(authority),
          relay_id_(std::move(relay_id)),
          instance_id_(std::move(instance_id)),
          generation_(generation),
          destination_(std::move(destination)),
          public_records_(public_records)
    {}

    [[nodiscard]] bool publish(
        const SignedNativeTrustSnapshot& snapshot,
        std::uint64_t now)
    {
        if (quarantined_ ||
            !destination_.is_absolute() ||
            destination_.filename().empty() ||
            snapshot.sequence <= published_sequence_ ||
            !verify_native_trust_snapshot(
                snapshot,
                authority_,
                relay_id_,
                instance_id_,
                generation_,
                now)) {
            return false;
        }

        std::vector<std::uint8_t> wire{};

        if (!encode_native_trust_wire(snapshot, wire))
            return false;

        const auto parent = destination_.parent_path();

        const int directory = ::open(
            parent.c_str(),
            O_RDONLY | O_DIRECTORY |
            O_NOFOLLOW | O_CLOEXEC);

        if (directory < 0)
            return false;

        struct Directory {
            int fd;
            ~Directory() { ::close(fd); }
        } directory_guard{directory};

        struct stat info{};

        if (::fstat(directory, &info) != 0 ||
            info.st_uid != ::geteuid() ||
            (info.st_mode &
                (S_IWGRP | S_IWOTH)) != 0) {
            return false;
        }

        const auto filename =
            destination_.filename().string();

        std::string temporary{};
        int fd = -1;

        for (unsigned attempt = 0; attempt < 32; ++attempt) {
            temporary =
                ".aegis-trust-" +
                std::to_string(::getpid()) + "-" +
                std::to_string(snapshot.sequence) + "-" +
                std::to_string(attempt);

            fd = ::openat(
                directory,
                temporary.c_str(),
                O_WRONLY | O_CREAT | O_EXCL |
                O_NOFOLLOW | O_CLOEXEC,
                0600);

            if (fd >= 0)
                break;

            if (errno != EEXIST)
                return false;
        }

        if (fd < 0)
            return false;

        std::size_t offset = 0;
        bool ok = true;

        while (offset < wire.size()) {
            const auto count = ::write(
                fd,
                wire.data() + offset,
                wire.size() - offset);

            if (count < 0 && errno == EINTR)
                continue;

            if (count <= 0) {
                ok = false;
                break;
            }

            offset += static_cast<std::size_t>(count);
        }

        if (ok && ::fchmod(fd, public_records_ ? 0644 : 0600) != 0)
            ok = false;

        if (ok && ::fsync(fd) != 0)
            ok = false;

        if (::close(fd) != 0)
            ok = false;

        if (!ok) {
            ::unlinkat(
                directory, temporary.c_str(), 0);
            return false;
        }

        if (::renameat(
                directory, temporary.c_str(),
                directory, filename.c_str()) != 0) {
            ::unlinkat(
                directory, temporary.c_str(), 0);
            return false;
        }

        // The replacement has occurred. If directory
        // synchronization fails, publication durability
        // is uncertain. Stop further publication.
        if (::fsync(directory) != 0) {
            quarantined_ = true;
            return false;
        }

        published_sequence_ = snapshot.sequence;
        return true;
    }

    [[nodiscard]] bool quarantined() const noexcept
    {
        return quarantined_;
    }

private:
    const crypto::HybridPublicKeys authority_;
    const std::string relay_id_;
    const std::string instance_id_;
    const std::uint64_t generation_;
    const std::filesystem::path destination_;
    const bool public_records_;

    std::uint64_t published_sequence_{};
    bool quarantined_{false};
};

} // namespace aegis::control
