#pragma once

#include <aegis/crypto/hybrid_signature.hpp>

#include <algorithm>
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <utility>

namespace aegis::control {

struct ReporterCredentialV2 {
    std::string reporter_id;
    std::uint64_t version{0};
    std::uint64_t not_before_ms{0};
    std::uint64_t not_after_ms{0};
    crypto::HybridPublicKeys public_keys{};
    std::set<std::string> authorized_relays;
};

class TrustedReporterRegistryV2 final {
public:
    bool install(const ReporterCredentialV2& credential)
    {
        if (credential.reporter_id.empty() ||
            credential.reporter_id.find('\0') !=
                std::string::npos ||
            credential.version == 0 ||
            credential.not_before_ms == 0 ||
            credential.not_after_ms <=
                credential.not_before_ms ||
            credential.authorized_relays.empty() ||
            all_zero(credential.public_keys.ed25519) ||
            all_zero(credential.public_keys.ml_dsa_65)) {
            return false;
        }

        for (const auto& relay :
             credential.authorized_relays) {
            if (relay.empty() ||
                relay.find('\0') != std::string::npos)
                return false;
        }

        const auto existing =
            records_.find(credential.reporter_id);

        if (existing != records_.end() &&
            credential.version <=
                existing->second.credential.version)
            return false;

        // A revoked identity cannot be reactivated by
        // merely installing a new credential version.
        if (revoked_identities_.contains(
                credential.reporter_id))
            return false;

        records_.insert_or_assign(
            credential.reporter_id,
            Record{credential, false});

        return true;
    }

    bool revoke(std::string_view reporter_id)
    {
        const auto it =
            records_.find(std::string(reporter_id));

        if (it == records_.end() ||
            it->second.revoked)
            return false;

        it->second.revoked = true;
        revoked_identities_.insert(
            std::string(reporter_id));

        return true;
    }

    bool resolve(
        std::string_view reporter_id,
        std::string_view relay_id,
        std::uint64_t now_ms,
        crypto::HybridPublicKeys& output) const
    {
        // Never expose keys retained from a previous lookup.
        output = {};

        if (reporter_id.empty() ||
            relay_id.empty() ||
            now_ms == 0)
            return false;

        const auto it =
            records_.find(std::string(reporter_id));

        if (it == records_.end() ||
            it->second.revoked ||
            revoked_identities_.contains(
                std::string(reporter_id)))
            return false;

        const auto& c = it->second.credential;

        if (now_ms < c.not_before_ms ||
            now_ms >= c.not_after_ms ||
            !c.authorized_relays.contains(
                std::string(relay_id)))
            return false;

        output = c.public_keys;
        return true;
    }

private:
    template <typename Array>
    static bool all_zero(const Array& bytes)
    {
        return std::all_of(
            bytes.begin(), bytes.end(),
            [](std::uint8_t value) {
                return value == 0;
            });
    }

    struct Record {
        ReporterCredentialV2 credential;
        bool revoked{false};
    };

    std::map<std::string, Record> records_;
    std::set<std::string> revoked_identities_;
};

} // namespace aegis::control
