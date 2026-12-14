#pragma once

#include <aegis/control/native_trust_publisher.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstdlib>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace aegis::trust {

class NativePublication final {
public:
    [[nodiscard]] bool initialize()
    {
        const char* source =
            std::getenv("AEGIS_NATIVE_TRUST_SOURCE");

        const char* destination =
            std::getenv("AEGIS_NATIVE_TRUST_DESTINATION");

        const char* pin =
            std::getenv("AEGIS_NATIVE_TRUST_AUTHORITY_PIN");

        const char* relay =
            std::getenv("AEGIS_NATIVE_TRUST_RELAY_ID");

        const char* instance =
            std::getenv("AEGIS_NATIVE_TRUST_INSTANCE_ID");

        const char* generation =
            std::getenv("AEGIS_NATIVE_TRUST_GENERATION");

        if (!source && !destination && !pin &&
            !relay && !instance && !generation) {
            return true;
        }

        if (!source || !destination || !pin ||
            !relay || !instance || !generation ||
            source[0] != '/' ||
            destination[0] != '/' ||
            pin[0] != '/' ||
            !*relay || !*instance ||
            std::string_view(source) == destination) {
            return false;
        }

        const std::string_view text{generation};

        const auto parsed = std::from_chars(
            text.data(),
            text.data() + text.size(),
            generation_);

        if (parsed.ec != std::errc{} ||
            parsed.ptr != text.data() + text.size() ||
            generation_ == 0) {
            return false;
        }

        std::vector<std::uint8_t> bytes{};

        const auto key_size =
            authority_.ed25519.size() +
            authority_.ml_dsa_65.size();

        if (!read_protected(pin, key_size, bytes) ||
            bytes.size() != key_size) {
            return false;
        }

        std::copy_n(
            bytes.begin(),
            authority_.ed25519.size(),
            authority_.ed25519.begin());

        std::copy(
            bytes.begin() + authority_.ed25519.size(),
            bytes.end(),
            authority_.ml_dsa_65.begin());

        source_ = source;
        relay_ = relay;
        instance_ = instance;

        publisher_ =
            std::make_unique<control::NativeTrustPublisher>(
                authority_,
                relay_,
                instance_,
                generation_,
                destination);

        return refresh();
    }

    [[nodiscard]] bool enabled() const noexcept
    {
        return publisher_ != nullptr;
    }

    [[nodiscard]] bool refresh()
    {
        if (!publisher_)
            return true;

        const auto seconds =
            std::chrono::duration_cast<
                std::chrono::seconds>(
                std::chrono::system_clock::now()
                    .time_since_epoch()).count();

        if (seconds <= 0)
            return false;

        const auto now =
            static_cast<std::uint64_t>(seconds);

        std::vector<std::uint8_t> wire{};

        if (!read_protected(
                source_, 16 * 1024 * 1024, wire)) {
            return false;
        }

        control::SignedNativeTrustSnapshot snapshot{};

        if (!control::decode_native_trust_wire(
                wire, snapshot) ||
            !control::verify_native_trust_snapshot(
                snapshot,
                authority_,
                relay_,
                instance_,
                generation_,
                now)) {
            return false;
        }

        if (snapshot.sequence == sequence_)
            return wire == last_wire_;

        if (snapshot.sequence < sequence_)
            return false;

        if (!publisher_->publish(snapshot, now))
            return false;

        sequence_ = snapshot.sequence;
        last_wire_ = std::move(wire);

        return true;
    }

private:
    static bool read_protected(
        const std::filesystem::path& path,
        std::size_t limit,
        std::vector<std::uint8_t>& output)
    {
        const int fd = ::open(
            path.c_str(),
            O_RDONLY | O_NOFOLLOW |
            O_NONBLOCK | O_CLOEXEC);

        if (fd < 0)
            return false;

        struct File {
            int fd;
            ~File() { ::close(fd); }
        } file{fd};

        struct stat info{};

        if (::fstat(fd, &info) != 0 ||
            !S_ISREG(info.st_mode) ||
            info.st_uid != ::geteuid() ||
            (info.st_mode & 0077) != 0 ||
            info.st_size <= 0 ||
            static_cast<std::uint64_t>(
                info.st_size) > limit) {
            return false;
        }

        std::vector<std::uint8_t> bytes(
            static_cast<std::size_t>(info.st_size));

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

        unsigned char extra{};
        ssize_t count{};

        do {
            count = ::read(fd, &extra, 1);
        } while (count < 0 && errno == EINTR);

        if (count != 0)
            return false;

        output = std::move(bytes);
        return true;
    }

    crypto::HybridPublicKeys authority_{};

    std::filesystem::path source_{};

    std::string relay_{};
    std::string instance_{};

    std::uint64_t generation_{};
    std::uint64_t sequence_{};

    std::vector<std::uint8_t> last_wire_{};

    std::unique_ptr<control::NativeTrustPublisher>
        publisher_{};
};

} // namespace aegis::trust
