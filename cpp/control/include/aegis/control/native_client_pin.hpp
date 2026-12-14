#pragma once
#include <aegis/control/native_credential_set.hpp>
#include <charconv>
#include <filesystem>
#include <optional>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <map>
#include <limits>

namespace aegis::control {
struct NativeClientPin {
    uid_t uid{};
    std::string initiator_id;
    crypto::HybridPublicKeys keys{};
};

// Administrator-provisioned pins only. Every path component must be root-owned
// and not writable by group/other; symlinks and hard-linked files are refused.
[[nodiscard]] inline bool read_native_root_file(
    const std::filesystem::path& path, std::size_t maximum,
    std::vector<std::uint8_t>& output)
{
    struct Fd { int fd{-1}; ~Fd() { if (fd >= 0) ::close(fd); } } current;
    try {
        if (!path.is_absolute() || path.lexically_normal() != path || path.filename().empty()) return false;
        current.fd = ::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (current.fd < 0) return false;
        struct stat s{};
        const auto trusted = [&]() {
            return ::fstat(current.fd, &s) == 0 && s.st_uid == 0 && (s.st_mode & 0022) == 0;
        };
        if (!trusted()) return false;
        for (const auto& part : path.parent_path().relative_path()) {
            const int next = ::openat(current.fd, part.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (next < 0) return false;
            ::close(current.fd); current.fd = next;
            if (!trusted() || !S_ISDIR(s.st_mode)) return false;
        }
        const int file = ::openat(current.fd, path.filename().c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (file < 0) return false;
        ::close(current.fd); current.fd = file;
        if (!trusted() || !S_ISREG(s.st_mode) || s.st_nlink != 1 ||
            s.st_size <= 0 || static_cast<std::uint64_t>(s.st_size) > maximum) return false;
        std::vector<std::uint8_t> bytes(static_cast<std::size_t>(s.st_size));
        std::size_t offset{};
        while (offset < bytes.size()) {
            const auto n = ::read(current.fd, bytes.data() + offset, bytes.size() - offset);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) return false;
            offset += static_cast<std::size_t>(n);
        }
        std::uint8_t extra{};
        ssize_t n;
        do { n = ::read(current.fd, &extra, 1); } while (n < 0 && errno == EINTR);
        if (n != 0) return false;
        output = std::move(bytes); return true;
    } catch (...) { return false; }
}

[[nodiscard]] inline std::optional<NativeClientPin> load_native_client_pin(
    const std::filesystem::path& config)
{
    try {
        std::vector<std::uint8_t> bytes;
        if (!read_native_root_file(config, 4096, bytes)) return std::nullopt;
        const std::string text(bytes.begin(), bytes.end());
        if (text.find('\0') != std::string::npos) return std::nullopt;
        std::map<std::string, std::string> fields;
        std::size_t offset{};
        while (offset < text.size()) {
            const auto end = text.find('\n', offset);
            const auto line = text.substr(offset, end == std::string::npos ? end : end - offset);
            const auto equals = line.find('=');
            if (equals == std::string::npos || equals == 0 || equals + 1 == line.size() ||
                !fields.emplace(line.substr(0, equals), line.substr(equals + 1)).second) return std::nullopt;
            if (end == std::string::npos) break;
            offset = end + 1;
        }
        if (fields.size() != 4 || fields["version"] != "1" ||
            !fields.contains("authorized_uid") || !fields.contains("public_key_file") ||
            !native_credential_identifier(fields["initiator_id"])) return std::nullopt;
        std::uint64_t uid{};
        const auto& uid_text = fields.at("authorized_uid");
        const auto parsed = std::from_chars(uid_text.data(), uid_text.data() + uid_text.size(), uid);
        if (parsed.ec != std::errc{} || parsed.ptr != uid_text.data() + uid_text.size() ||
            uid == 0 || uid >= std::numeric_limits<uid_t>::max()) return std::nullopt;
        NativeClientPin result{};
        result.uid = static_cast<uid_t>(uid); result.initiator_id = fields.at("initiator_id");
        if (!read_native_root_file(fields.at("public_key_file"), 1984, bytes) ||
            bytes.size() != result.keys.ed25519.size() + result.keys.ml_dsa_65.size()) return std::nullopt;
        std::copy_n(bytes.begin(), result.keys.ed25519.size(), result.keys.ed25519.begin());
        std::copy(bytes.begin() + result.keys.ed25519.size(), bytes.end(), result.keys.ml_dsa_65.begin());
        const auto nonzero = [](const auto& a) { return std::any_of(a.begin(), a.end(), [](auto b) { return b != 0; }); };
        if (!nonzero(result.keys.ed25519) || !nonzero(result.keys.ml_dsa_65)) return std::nullopt;
        return result;
    } catch (...) { return std::nullopt; }
}
} // namespace aegis::control
