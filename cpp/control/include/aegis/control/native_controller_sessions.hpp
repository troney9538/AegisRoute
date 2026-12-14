#pragma once

#include <aegis/control/native_credential_ipc.hpp>
#include <atomic>
#include <functional>
#include <map>
#include <memory>
#include <mutex>

namespace aegis::control {

// Controller-owned session registry. Enrollment is a trusted local operation;
// credential request bytes never create or update entries in this registry.
// The caller selects an entry from its authenticated endpoint/session binding.
// Connected descriptors remain owned by the caller and are shut down here.
class NativeControllerSessions final {
public:
    using Authorization = std::function<bool()>;
    using Issue = std::function<bool(
        const std::array<std::uint8_t, 32>&, NativeCredentialSet&)>;
    static constexpr std::size_t capacity = 128;

    NativeControllerSessions() = default;
    ~NativeControllerSessions() {
        std::lock_guard lock(mutex_);
        for (auto& [key, entry] : entries_) {
            (void)key;
            entry->active.store(false);
        }
    }
    NativeControllerSessions(const NativeControllerSessions&) = delete;
    NativeControllerSessions& operator=(const NativeControllerSessions&) = delete;

    [[nodiscard]] bool enroll(
        const NativeCredentialIpcSession& authenticated_session,
        std::uint64_t expires_at,
        Authorization current_authorization,
        Issue issue)
    {
        try {
            const auto& s = authenticated_session;
            const auto enrollment_time = native_credential_time();
            const auto nonzero = [](const auto& key) {
                return std::any_of(key.begin(), key.end(), [](auto b) { return b != 0; });
            };
            if (!native_credential_identifier(s.session_id) ||
                !native_credential_identifier(s.initiator_id) ||
                s.authorized_uid == static_cast<uid_t>(-1) ||
                !nonzero(s.initiator_keys.ed25519) ||
                !nonzero(s.initiator_keys.ml_dsa_65) ||
                (s.direction != ExtensionGrantDirection::outbound &&
                 s.direction != ExtensionGrantDirection::return_path) ||
                enrollment_time == 0 || expires_at <= enrollment_time ||
                !current_authorization || !issue)
                return false;

            auto entry = std::make_shared<Entry>(s, expires_at,
                std::move(current_authorization), std::move(issue));
            std::lock_guard lock(mutex_);
            const auto now = native_credential_time();
            for (auto it = entries_.begin(); it != entries_.end();) {
                if (it->second->expires_at <= now) {
                    it->second->active.store(false);
                    it = entries_.erase(it);
                } else {
                    ++it;
                }
            }
            if (entries_.size() >= capacity)
                return false;
            return entries_.emplace(Key{s.session_id, s.direction}, std::move(entry)).second;
        } catch (...) {
            return false;
        }
    }

    [[nodiscard]] bool revoke(
        const std::string& session_id, ExtensionGrantDirection direction)
    {
        std::lock_guard lock(mutex_);
        const auto found = entries_.find(Key{session_id, direction});
        if (found == entries_.end())
            return false;
        // A transaction already holding this record cannot inherit a later
        // enrollment with the same session name and direction.
        found->second->active.store(false);
        entries_.erase(found);
        return true;
    }

    [[nodiscard]] bool serve_connected(
        int fd,
        const std::string& locally_bound_session,
        ExtensionGrantDirection locally_bound_direction,
        std::chrono::milliseconds timeout = std::chrono::milliseconds{5000})
    {
        credential_ipc_detail::Shutdown close_transaction{fd};
        try {
            std::shared_ptr<Entry> entry;
            {
                std::lock_guard lock(mutex_);
                const auto found = entries_.find(
                    Key{locally_bound_session, locally_bound_direction});
                if (found == entries_.end())
                    return false;
                entry = found->second;
            }
            const auto authorized = [entry]() {
                const auto now = native_credential_time();
                return entry->active.load() &&
                    now != 0 && now < entry->expires_at &&
                    entry->authorize() && entry->active.load() &&
                    native_credential_time() < entry->expires_at;
            };
            return serve_native_credentials(fd, entry->session, authorized,
                [entry](const auto& nonce, NativeCredentialSet& output) {
                    return entry->issue(nonce, output);
                }, timeout);
        } catch (...) {
            return false;
        }
    }

    [[nodiscard]] std::size_t size() const {
        std::lock_guard lock(mutex_);
        return entries_.size();
    }

private:
    using Key = std::pair<std::string, ExtensionGrantDirection>;
    struct Entry {
        NativeCredentialIpcSession session;
        std::uint64_t expires_at;
        Authorization authorize;
        Issue issue;
        std::atomic<bool> active{true};
        Entry(const NativeCredentialIpcSession& s, std::uint64_t expiry,
              Authorization authorization, Issue issuer)
            : session(s), expires_at(expiry),
              authorize(std::move(authorization)), issue(std::move(issuer)) {}
    };
    mutable std::mutex mutex_;
    std::map<Key, std::shared_ptr<Entry>> entries_;
};

} // namespace aegis::control
