#pragma once

#include <aegis/control/native_trust_wire.hpp>
#include "native_trust_replay.hpp"

#include <cerrno>
#include <chrono>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace aegis::relay {

class NativeTrustReceiver final {
public:
    NativeTrustReceiver(
        const crypto::HybridPublicKeys& authority,
        std::string relay_id,
        std::string instance_id,
        std::uint64_t generation,
        std::filesystem::path snapshot_path,
        NativeTrustReplay& replay,
        std::optional<uid_t> publisher_uid = std::nullopt)
        : authority_(authority),
          relay_id_(std::move(relay_id)),
          instance_id_(std::move(instance_id)),
          generation_(generation),
          snapshot_path_(std::move(snapshot_path)),
          resolver_(authority),
          replay_(replay),
          publisher_uid_(publisher_uid)
    {}

    NativeTrustReceiver(const NativeTrustReceiver&) = delete;

    NativeTrustReceiver& operator=(
        const NativeTrustReceiver&) = delete;

    [[nodiscard]] bool refresh(std::uint64_t now)
    {
        if (now == 0 ||
            generation_ == 0 ||
            relay_id_.empty() ||
            instance_id_.empty() ||
            !snapshot_path_.is_absolute()) {
            resolver_.invalidate();
            available_ = false;
            return false;
        }

        std::vector<std::uint8_t> wire{};

        if (!read_snapshot(wire)) {
            resolver_.invalidate();
            available_ = false;
            return false;
        }

        control::SignedNativeTrustSnapshot snapshot{};

        if (!control::decode_native_trust_wire(
                wire, snapshot) ||
            !control::verify_native_trust_snapshot(
                snapshot,
                authority_,
                relay_id_,
                instance_id_,
                generation_,
                now)) {
            resolver_.invalidate();
            available_ = false;
            return false;
        }

        // Polling the same authenticated snapshot is not
        // a new authorization installation.
        if (snapshot.sequence == installed_sequence_) {
            if (wire != installed_wire_ || !available_) {
                resolver_.invalidate();
                available_ = false;
                return false;
            }

            return true;
        }

        // Persist the sequence before releasing credentials.
        if (!replay_.consume(snapshot.sequence)) {
            resolver_.invalidate();
            available_ = false;
            return false;
        }

        if (!control::install_signed_native_trust(
                resolver_,
                snapshot,
                authority_,
                relay_id_,
                instance_id_,
                generation_,
                now)) {
            resolver_.invalidate();
            available_ = false;
            return false;
        }

        installed_sequence_ = snapshot.sequence;
        installed_wire_ = std::move(wire);
        available_ = true;

        return true;
    }

    [[nodiscard]]
    std::optional<control::NativeResolvedCredential>
    resolve(std::string_view identity)
    {
        const auto seconds =
            std::chrono::duration_cast<
                std::chrono::seconds>(
                    std::chrono::system_clock::now()
                        .time_since_epoch()).count();

        if (seconds <= 0)
            return std::nullopt;

        const auto now =
            static_cast<std::uint64_t>(seconds);

        if (!refresh(now)) {
            available_ = false;
            return std::nullopt;
        }

        return resolver_.resolve(identity, now);
    }

    [[nodiscard]]
    std::optional<control::NativeTerminalTrustContext>
    resolve_boundary(
        control::ExtensionGrantDirection direction,
        control::NativeBoundaryAddressFamily family)
    {
        const auto seconds =
            std::chrono::duration_cast<
                std::chrono::seconds>(
                    std::chrono::system_clock::now()
                        .time_since_epoch()).count();

        if (seconds <= 0)
            return std::nullopt;

        const auto now =
            static_cast<std::uint64_t>(seconds);

        if (!refresh(now)) {
            available_ = false;
            return std::nullopt;
        }

        return resolver_.resolve_boundary(
            direction, now, family);
    }

    [[nodiscard]]
    std::optional<control::NativeResolvedBoundaryCredential>
    resolve_authenticated_boundary(
        control::ExtensionGrantDirection direction,
        control::NativeBoundaryAddressFamily family)
    {
        const auto seconds =
            std::chrono::duration_cast<
                std::chrono::seconds>(
                    std::chrono::system_clock::now()
                        .time_since_epoch()).count();

        if (seconds <= 0)
            return std::nullopt;

        const auto now =
            static_cast<std::uint64_t>(seconds);

        if (!refresh(now)) {
            available_ = false;
            return std::nullopt;
        }

        return resolver_.resolve_authenticated_boundary(
            direction, now, family);
    }

private:
    [[nodiscard]] bool read_snapshot(
        std::vector<std::uint8_t>& output) const
    {
        const int fd = ::open(
            snapshot_path_.c_str(),
            O_RDONLY |
            O_CLOEXEC |
            O_NOFOLLOW |
            O_NONBLOCK);

        if (fd < 0)
            return false;

        struct Descriptor {
            int value;
            ~Descriptor() { ::close(value); }
        } descriptor{fd};

        struct stat before{};

        if (::fstat(fd, &before) != 0 ||
            !S_ISREG(before.st_mode) ||
            before.st_nlink != 1 ||
            before.st_size <= 0 ||
            static_cast<std::uint64_t>(
                before.st_size) >
                control::max_native_trust_wire_size ||
            (before.st_uid != 0 &&
             before.st_uid != ::geteuid() &&
             (!publisher_uid_ || before.st_uid != *publisher_uid_)) ||
            (before.st_mode &
                (S_IWGRP | S_IWOTH)) != 0) {
            return false;
        }

        std::vector<std::uint8_t> bytes(
            static_cast<std::size_t>(before.st_size));

        std::size_t offset = 0;

        while (offset < bytes.size()) {
            const auto count = ::read(
                fd,
                bytes.data() + offset,
                bytes.size() - offset);

            if (count < 0 && errno == EINTR)
                continue;

            if (count <= 0)
                return false;

            offset += static_cast<std::size_t>(count);
        }

        std::uint8_t extra{};
        ssize_t count{};

        do {
            count = ::read(fd, &extra, 1);
        } while (count < 0 && errno == EINTR);

        if (count != 0)
            return false;

        struct stat after{};

        if (::fstat(fd, &after) != 0 ||
            before.st_size != after.st_size ||
            before.st_mtim.tv_sec !=
                after.st_mtim.tv_sec ||
            before.st_mtim.tv_nsec !=
                after.st_mtim.tv_nsec ||
            before.st_ctim.tv_sec !=
                after.st_ctim.tv_sec ||
            before.st_ctim.tv_nsec !=
                after.st_ctim.tv_nsec) {
            return false;
        }

        output = std::move(bytes);
        return true;
    }

    const crypto::HybridPublicKeys authority_;
    const std::string relay_id_;
    const std::string instance_id_;
    const std::uint64_t generation_;
    const std::filesystem::path snapshot_path_;

    control::NativeTrustResolver resolver_;
    NativeTrustReplay& replay_;
    const std::optional<uid_t> publisher_uid_;

    std::uint64_t installed_sequence_{};
    std::vector<std::uint8_t> installed_wire_{};
    bool available_{false};
};

} // namespace aegis::relay
