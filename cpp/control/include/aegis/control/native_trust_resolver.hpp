#pragma once

#include <aegis/control/native_allocation_context.hpp>
#include <aegis/control/native_terminal_authorization.hpp>

#include <arpa/inet.h>
#include <algorithm>

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace aegis::control {

struct NativeInitiatorCredential {
    std::string identity{};
    crypto::HybridPublicKeys keys{};
    std::uint64_t inventory_generation{};
    std::uint64_t expires_at{};
    bool revoked{true};
    bool circuit_initiation_allowed{false};
};

enum class NativeBoundaryAddressFamily : std::uint8_t {
    ipv4 = 4,
    ipv6 = 6
};

struct NativeBoundaryCredential {
    NativeBoundary boundary{};
    std::string identity{};
    std::string instance_id{};
    std::string address{};
    std::uint16_t port{};
    std::uint64_t inventory_generation{};
    std::uint64_t expires_at{};
    bool revoked{true};
    std::string alternate_address{};
    std::uint16_t alternate_port{};
    crypto::HybridPublicKeys identity_keys{};
};

[[nodiscard]] inline int native_boundary_address_family(
    const std::string& address)
{
    if (address.empty() ||
        address.size() > 45 ||
        address.find('\0') != std::string::npos) {
        return AF_UNSPEC;
    }

    in_addr ipv4{};
    in6_addr ipv6{};

    if (::inet_pton(
            AF_INET, address.c_str(), &ipv4) == 1) {
        return AF_INET;
    }

    if (::inet_pton(
            AF_INET6, address.c_str(), &ipv6) == 1 &&
        !IN6_IS_ADDR_V4MAPPED(&ipv6)) {
        return AF_INET6;
    }

    return AF_UNSPEC;
}

[[nodiscard]] inline bool valid_native_boundary(
    const NativeBoundaryCredential& credential,
    std::uint64_t generation)
{
    const auto valid_identity = [](std::string_view value) {
        if (value.empty() || value.size() > 128)
            return false;

        for (unsigned char c : value) {
            if (c < 33 || c > 126)
                return false;
        }

        return true;
    };

    if ((credential.boundary != NativeBoundary::edge &&
         credential.boundary != NativeBoundary::exit) ||
        !valid_identity(credential.identity) ||
        !valid_identity(credential.instance_id) ||
        credential.address.empty() ||
        credential.address.size() > 45 ||
        credential.address.find('\0') != std::string::npos ||
        credential.port == 0 ||
        generation == 0 ||
        credential.inventory_generation != generation ||
        credential.expires_at == 0) {
        return false;
    }

    const auto primary =
        native_boundary_address_family(
            credential.address);

    if (primary == AF_UNSPEC)
        return false;

    if (credential.alternate_address.empty())
        return credential.alternate_port == 0;

    const auto alternate =
        native_boundary_address_family(
            credential.alternate_address);

    return credential.alternate_port != 0 &&
           alternate != AF_UNSPEC &&
           alternate != primary;
}

struct NativeResolvedCredential {
    NativeRelayTrustContext relay_trust{};
    std::string initiator_id{};
    crypto::HybridPublicKeys initiator_keys{};
};


// Boundary transport requires both independently
// authenticated identity keys.

[[nodiscard]] inline bool
native_boundary_identity_keys_present(
    const crypto::HybridPublicKeys& keys)
{
    const auto nonzero = [](const auto& key) {
        return std::any_of(
            key.begin(),
            key.end(),
            [](std::uint8_t value) {
                return value != 0;
            });
    };

    return nonzero(keys.ed25519) &&
           nonzero(keys.ml_dsa_65);
}

struct NativeResolvedBoundaryCredential {
    NativeTerminalTrustContext terminal_trust{};
    crypto::HybridPublicKeys identity_keys{};
    std::uint64_t snapshot_sequence{};
    std::uint64_t expires_at{};
};

struct SignedNativeTrustSnapshot;


class NativeTrustResolver {
    friend bool install_signed_native_trust(
        NativeTrustResolver&,
        const SignedNativeTrustSnapshot&,
        const crypto::HybridPublicKeys&,
        std::string_view,
        std::string_view,
        std::uint64_t,
        std::uint64_t);

public:
    using Credentials =
        std::map<std::string,
                 NativeInitiatorCredential,
                 std::less<>>;

    using Boundaries =
        std::map<NativeBoundary, NativeBoundaryCredential>;

    // This is an internal installation boundary.
    // Only authenticated Trust state may populate it.
    // Never populate from incoming circuit messages.
    explicit NativeTrustResolver(
        const crypto::HybridPublicKeys& authority)
        : authority_(authority)
    {}

    NativeTrustResolver() = delete;

    NativeTrustResolver(const NativeTrustResolver&) = delete;
    NativeTrustResolver& operator=(
        const NativeTrustResolver&) = delete;

private:
    const crypto::HybridPublicKeys authority_;

    [[nodiscard]] bool install_verified_snapshot(
        NativeRelayTrustContext trust,
        Credentials credentials,
        Boundaries boundaries,
        std::uint64_t snapshot_sequence,
        std::uint64_t expires_at,
        std::uint64_t now)
    {
        if (now == 0 ||
            snapshot_sequence == 0 ||
            snapshot_sequence <= sequence_ ||
            expires_at <= now ||
            trust.inventory_generation == 0 ||
            trust.inventory_generation <
                trust_.inventory_generation ||
            trust.relay_id.empty() ||
            trust.relay_instance_id.empty() ||
            trust.issuer_key_id.empty() ||
            credentials.size() > 4096) {
            return false;
        }

        for (const auto& [identity, credential] :
             credentials) {
            if (identity.empty() ||
                identity.size() > 128 ||
                identity != credential.identity ||
                credential.inventory_generation !=
                    trust.inventory_generation) {
                return false;
            }

            for (unsigned char c : identity) {
                if (c < 33 || c > 126)
                    return false;
            }
        }

        if (boundaries.size() > 2)
            return false;

        for (const auto& [role, boundary] : boundaries) {
            if (role != boundary.boundary ||
                boundary.identity == trust.relay_id ||
                !valid_native_boundary(
                    boundary, trust.inventory_generation)) {
                return false;
            }
        }

        if (boundaries.size() == 2 &&
            boundaries.begin()->second.identity ==
                boundaries.rbegin()->second.identity) {
            return false;
        }

        boundaries_ = std::move(boundaries);
        trust_ = std::move(trust);
        credentials_ = std::move(credentials);
        sequence_ = snapshot_sequence;
        expires_at_ = expires_at;

        return true;
    }

public:
    [[nodiscard]]
    std::optional<NativeResolvedCredential> resolve(
        std::string_view identity,
        std::uint64_t now) const
    {
        if (now == 0 ||
            sequence_ == 0 ||
            now >= expires_at_) {
            return std::nullopt;
        }

        const auto it = credentials_.find(identity);

        if (it == credentials_.end())
            return std::nullopt;

        const auto& credential = it->second;

        if (credential.revoked ||
            !credential.circuit_initiation_allowed ||
            credential.expires_at <= now ||
            credential.inventory_generation !=
                trust_.inventory_generation) {
            return std::nullopt;
        }

        return NativeResolvedCredential{
            trust_,
            credential.identity,
            credential.keys
        };
    }

    [[nodiscard]]
    std::optional<NativeTerminalTrustContext> resolve_boundary(
        ExtensionGrantDirection direction,
        std::uint64_t now,
        std::optional<NativeBoundaryAddressFamily> family =
            std::nullopt) const
    {
        if (now == 0 ||
            sequence_ == 0 ||
            now >= expires_at_) {
            return std::nullopt;
        }

        NativeBoundary role{};

        if (direction == ExtensionGrantDirection::outbound)
            role = NativeBoundary::exit;
        else if (direction == ExtensionGrantDirection::return_path)
            role = NativeBoundary::edge;
        else
            return std::nullopt;

        const auto it = boundaries_.find(role);

        if (it == boundaries_.end())
            return std::nullopt;

        const auto& boundary = it->second;

        if (boundary.revoked ||
            boundary.expires_at <= now ||
            !valid_native_boundary(
                boundary, trust_.inventory_generation)) {
            return std::nullopt;
        }

        NativeTerminalTrustContext result{};

        result.relay = trust_;
        result.boundary = boundary.boundary;
        result.boundary_id = boundary.identity;
        result.boundary_instance_id = boundary.instance_id;
        result.boundary_address = boundary.address;
        result.boundary_port = boundary.port;

        if (family) {
            int requested = AF_UNSPEC;

            if (*family ==
                    NativeBoundaryAddressFamily::ipv4) {
                requested = AF_INET;
            } else if (*family ==
                    NativeBoundaryAddressFamily::ipv6) {
                requested = AF_INET6;
            } else {
                return std::nullopt;
            }

            if (native_boundary_address_family(
                    boundary.address) != requested) {
                if (native_boundary_address_family(
                        boundary.alternate_address) !=
                        requested) {
                    return std::nullopt;
                }

                result.boundary_address =
                    boundary.alternate_address;
                result.boundary_port =
                    boundary.alternate_port;
            }
        }

        return result;
    }


    // Resolve endpoint and identity keys from the same
    // authenticated snapshot. Never accept peer-supplied
    // verification keys.

    [[nodiscard]]
    std::optional<NativeResolvedBoundaryCredential>
    resolve_authenticated_boundary(
        ExtensionGrantDirection direction,
        std::uint64_t now,
        std::optional<NativeBoundaryAddressFamily> family =
            std::nullopt) const
    {
        const auto terminal =
            resolve_boundary(direction, now, family);

        if (!terminal)
            return std::nullopt;

        const auto it =
            boundaries_.find(terminal->boundary);

        if (it == boundaries_.end())
            return std::nullopt;

        const auto& credential = it->second;

        if (!native_boundary_identity_keys_present(
                credential.identity_keys) ||
            credential.identity != terminal->boundary_id ||
            credential.instance_id !=
                terminal->boundary_instance_id ||
            credential.inventory_generation !=
                terminal->relay.inventory_generation) {
            return std::nullopt;
        }

        // Authority and allocation signing identities
        // must not double as boundary identities.

        const auto overlaps =
            [](const auto& a, const auto& b) {
                return a.ed25519 == b.ed25519 ||
                       a.ml_dsa_65 == b.ml_dsa_65;
            };

        if (overlaps(credential.identity_keys, authority_) ||
            overlaps(
                credential.identity_keys,
                trust_.allocation_issuer_keys) ||
            overlaps(
                credential.identity_keys,
                trust_.grant_issuer_keys)) {
            return std::nullopt;
        }

        // Edge and Exit must not share either
        // long-term signing identity.

        for (const auto& [role, other] : boundaries_) {
            if (role != terminal->boundary &&
                overlaps(
                    credential.identity_keys,
                    other.identity_keys)) {
                return std::nullopt;
            }
        }

        return NativeResolvedBoundaryCredential{
            *terminal,
            credential.identity_keys,
            sequence_,
            std::min(expires_at_, credential.expires_at)
        };
    }

    void invalidate() noexcept
    {
        credentials_.clear();
        boundaries_.clear();
        expires_at_ = 0;

        // Retain sequence and generation high-water marks.
    }

private:
    NativeRelayTrustContext trust_{};
    Credentials credentials_{};
    Boundaries boundaries_{};
    std::uint64_t sequence_{};
    std::uint64_t expires_at_{};
};

} // namespace aegis::control
