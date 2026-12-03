#pragma once

#include <aegis/control/native_trust_resolver.hpp>

#include <vector>

namespace aegis::control {

struct SignedNativeTrustSnapshot {
    NativeRelayTrustContext trust{};
    NativeTrustResolver::Credentials credentials{};
    NativeTrustResolver::Boundaries boundaries{};
    std::uint64_t sequence{};
    std::uint64_t issued_at{};
    std::uint64_t expires_at{};
    crypto::HybridSignature signature{};
};

[[nodiscard]] inline bool encode_native_trust_snapshot(
    const SignedNativeTrustSnapshot& snapshot,
    std::vector<std::uint8_t>& output)
{
    if (snapshot.sequence == 0 ||
        snapshot.issued_at == 0 ||
        snapshot.expires_at <= snapshot.issued_at ||
        snapshot.expires_at - snapshot.issued_at > 60 ||
        snapshot.trust.inventory_generation == 0 ||
        snapshot.credentials.size() > 4096) {
        return false;
    }

    constexpr std::string_view domain{
        "AegisRoute/NativeTrustSnapshot/v4"
    };

    std::vector<std::uint8_t> bytes(
        domain.begin(), domain.end());

    bytes.push_back(0);

    const auto number = [&](std::uint64_t value) {
        for (int shift = 56; shift >= 0; shift -= 8) {
            bytes.push_back(
                static_cast<std::uint8_t>(
                    value >> shift));
        }
    };

    const auto text = [&](std::string_view value) {
        if (value.empty() || value.size() > 128)
            return false;

        for (unsigned char c : value) {
            if (c < 33 || c > 126)
                return false;
        }

        number(value.size());

        bytes.insert(
            bytes.end(), value.begin(), value.end());

        return true;
    };

    const auto keys =
        [&](const crypto::HybridPublicKeys& value) {
            bytes.insert(
                bytes.end(),
                value.ed25519.begin(),
                value.ed25519.end());

            bytes.insert(
                bytes.end(),
                value.ml_dsa_65.begin(),
                value.ml_dsa_65.end());
        };

    number(snapshot.sequence);
    number(snapshot.issued_at);
    number(snapshot.expires_at);
    number(snapshot.trust.inventory_generation);

    if (!text(snapshot.trust.issuer_key_id) ||
        !text(snapshot.trust.relay_id) ||
        !text(snapshot.trust.relay_instance_id)) {
        return false;
    }

    keys(snapshot.trust.allocation_issuer_keys);
    keys(snapshot.trust.grant_issuer_keys);

    number(snapshot.credentials.size());

    for (const auto& [identity, credential] :
         snapshot.credentials) {

        if (identity != credential.identity ||
            credential.inventory_generation !=
                snapshot.trust.inventory_generation ||
            !text(identity)) {
            return false;
        }

        keys(credential.keys);

        number(credential.inventory_generation);
        number(credential.expires_at);

        bytes.push_back(credential.revoked ? 1 : 0);

        bytes.push_back(
            credential.circuit_initiation_allowed ? 1 : 0);
    }

    if (snapshot.boundaries.size() > 2)
        return false;

    if (snapshot.boundaries.size() == 2 &&
        snapshot.boundaries.begin()->second.identity ==
            snapshot.boundaries.rbegin()->second.identity) {
        return false;
    }

    number(snapshot.boundaries.size());

    for (const auto& [role, boundary] : snapshot.boundaries) {
        if (role != boundary.boundary ||
            boundary.identity == snapshot.trust.relay_id ||
            !valid_native_boundary(
                boundary,
                snapshot.trust.inventory_generation)) {
            return false;
        }

        number(static_cast<std::uint64_t>(role));

        if (!text(boundary.identity) ||
            !text(boundary.instance_id) ||
            !text(boundary.address)) {
            return false;
        }

        keys(boundary.identity_keys);
        number(boundary.port);
        number(boundary.inventory_generation);
        number(boundary.expires_at);
        bytes.push_back(boundary.revoked ? 1 : 0);

        const bool has_alternate =
            !boundary.alternate_address.empty();

        bytes.push_back(has_alternate ? 1 : 0);

        if (has_alternate) {
            if (!text(boundary.alternate_address))
                return false;

            number(boundary.alternate_port);
        }
    }

    output = std::move(bytes);
    return true;
}

[[nodiscard]] inline bool sign_native_trust_snapshot(
    SignedNativeTrustSnapshot& snapshot,
    const crypto::Ed25519PrivateKey& ed25519,
    const crypto::MlDsa65PrivateKey& ml_dsa)
{
    std::vector<std::uint8_t> bytes{};

    if (!encode_native_trust_snapshot(snapshot, bytes))
        return false;

    crypto::HybridSignature signature{};

    if (!crypto::hybrid_sign(
            ed25519, ml_dsa, bytes, signature)) {
        return false;
    }

    snapshot.signature = std::move(signature);
    return true;
}

[[nodiscard]] inline bool verify_native_trust_snapshot(
    const SignedNativeTrustSnapshot& snapshot,
    const crypto::HybridPublicKeys& pinned_authority,
    std::string_view expected_relay,
    std::string_view expected_instance,
    std::uint64_t expected_generation,
    std::uint64_t now)
{
    if (now == 0 ||
        expected_generation == 0 ||
        snapshot.issued_at > now ||
        snapshot.expires_at <= now ||
        snapshot.trust.relay_id != expected_relay ||
        snapshot.trust.relay_instance_id != expected_instance ||
        snapshot.trust.inventory_generation !=
            expected_generation) {
        return false;
    }

    std::vector<std::uint8_t> bytes{};

    return encode_native_trust_snapshot(snapshot, bytes) &&
        crypto::hybrid_verify(
            pinned_authority,
            bytes,
            snapshot.signature);
}

[[nodiscard]] inline bool install_signed_native_trust(
    NativeTrustResolver& resolver,
    const SignedNativeTrustSnapshot& snapshot,
    const crypto::HybridPublicKeys& pinned_authority,
    std::string_view expected_relay,
    std::string_view expected_instance,
    std::uint64_t expected_generation,
    std::uint64_t now)
{
    if (pinned_authority.ed25519 !=
            resolver.authority_.ed25519 ||
        pinned_authority.ml_dsa_65 !=
            resolver.authority_.ml_dsa_65) {
        return false;
    }

    if (!verify_native_trust_snapshot(
            snapshot,
            pinned_authority,
            expected_relay,
            expected_instance,
            expected_generation,
            now)) {
        return false;
    }

    return resolver.install_verified_snapshot(
        snapshot.trust,
        snapshot.credentials,
        snapshot.boundaries,
        snapshot.sequence,
        snapshot.expires_at,
        now);
}

} // namespace aegis::control
