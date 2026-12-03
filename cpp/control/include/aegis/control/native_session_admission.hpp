#pragma once

#include <aegis/control/native_admission_envelope.hpp>
#include <aegis/control/native_terminal_admission.hpp>

#include <openssl/rand.h>
#include <openssl/sha.h>
#include <array>
#include <span>
#include <string>
#include <vector>

namespace aegis::control {

struct NativeHopSessionCertificate {
    // Opaque and distinct for each hop. No complete route or global
    // session identifier is sent to a relay.
    std::array<std::uint8_t, 32> reference{};
    std::uint64_t expires_at{};
    std::array<std::uint8_t, 32> credential_digest{};
    crypto::HybridSignature signature{};
};

inline constexpr std::size_t native_session_certificate_size =
    5 + 32 + 8 + 32 +
    crypto::HybridSignature{}.ed25519.size() +
    crypto::HybridSignature{}.ml_dsa_65.size();

struct NativeSessionPayloadInfo {
    std::string relay_id{};
    std::string relay_instance_id{};
    std::uint64_t circuit_id{};
    std::uint64_t inventory_generation{};
    std::uint64_t expires_at{};
    ExtensionGrantDirection direction{};
    std::string initiator_id{};
    crypto::HybridPublicKeys initiator_keys{};
};

[[nodiscard]] inline bool native_session_digest(
    std::uint8_t type,
    std::span<const std::uint8_t> allocation,
    std::span<const std::uint8_t> ownership,
    std::array<std::uint8_t, 32>& output)
{
    if (allocation.empty() || ownership.empty() ||
        allocation.size() > 65536 || ownership.size() > 65536)
        return false;

    constexpr std::string_view domain{
        "AegisRoute/NativeHopSessionCredential/v1"
    };
    std::vector<std::uint8_t> bytes(domain.begin(), domain.end());
    bytes.push_back(0);
    bytes.push_back(type);
    for (auto field : {allocation, ownership}) {
        const auto length = static_cast<std::uint32_t>(field.size());
        for (int shift = 24; shift >= 0; shift -= 8)
            bytes.push_back(static_cast<std::uint8_t>(length >> shift));
        bytes.insert(bytes.end(), field.begin(), field.end());
    }
    std::array<std::uint8_t, 32> digest{};
    if (::SHA256(bytes.data(), bytes.size(), digest.data()) == nullptr)
        return false;
    output = digest;
    return true;
}

[[nodiscard]] inline bool native_intermediate_session_digest(
    const SignedNativeAllocationContext& allocation,
    const NativeInitiatorBinding& ownership,
    std::array<std::uint8_t, 32>& output)
{
    std::vector<std::uint8_t> a{}, o{};
    return encode_signed_native_allocation(allocation, a) &&
        encode_native_initiator_wire(ownership, o) &&
        native_session_digest(1, a, o, output);
}

[[nodiscard]] inline bool native_terminal_session_digest(
    const SignedNativeTerminalAuthorization& authorization,
    const NativeTerminalInitiatorBinding& ownership,
    std::array<std::uint8_t, 32>& output)
{
    std::vector<std::uint8_t> a{}, o{};
    if (!encode_native_terminal_wire(authorization, a) ||
        !encode_native_terminal_initiator_binding(ownership, o))
        return false;
    o.insert(o.end(), ownership.signature.ed25519.begin(),
             ownership.signature.ed25519.end());
    o.insert(o.end(), ownership.signature.ml_dsa_65.begin(),
             ownership.signature.ml_dsa_65.end());
    return native_session_digest(2, a, o, output);
}

[[nodiscard]] inline bool native_session_certificate_body(
    const NativeHopSessionCertificate& certificate,
    std::vector<std::uint8_t>& output)
{
    if (certificate.expires_at == 0 ||
        !std::any_of(
            certificate.reference.begin(), certificate.reference.end(),
            [](auto value) { return value != 0; }))
        return false;

    constexpr std::string_view domain{
        "AegisRoute/NativeHopSessionCertificate/v1"
    };
    std::vector<std::uint8_t> bytes(domain.begin(), domain.end());
    bytes.push_back(0);
    bytes.insert(bytes.end(), certificate.reference.begin(),
                 certificate.reference.end());
    for (int shift = 56; shift >= 0; shift -= 8)
        bytes.push_back(static_cast<std::uint8_t>(
            certificate.expires_at >> shift));
    bytes.insert(bytes.end(), certificate.credential_digest.begin(),
                 certificate.credential_digest.end());
    output = std::move(bytes);
    return true;
}

[[nodiscard]] inline bool issue_native_session_certificate(
    const std::array<std::uint8_t, 32>& digest,
    std::uint64_t expires_at,
    const crypto::Ed25519PrivateKey& allocation_ed,
    const crypto::MlDsa65PrivateKey& allocation_pq,
    NativeHopSessionCertificate& output)
{
    NativeHopSessionCertificate candidate{};
    candidate.expires_at = expires_at;
    candidate.credential_digest = digest;
    std::vector<std::uint8_t> body{};
    if (RAND_bytes(candidate.reference.data(), 32) != 1 ||
        !native_session_certificate_body(candidate, body) ||
        !crypto::hybrid_sign(
            allocation_ed, allocation_pq, body, candidate.signature))
        return false;
    output = std::move(candidate);
    return true;
}

[[nodiscard]] inline bool encode_native_session_certificate(
    const NativeHopSessionCertificate& certificate,
    std::vector<std::uint8_t>& output)
{
    std::vector<std::uint8_t> body{};
    if (!native_session_certificate_body(certificate, body))
        return false;

    std::vector<std::uint8_t> bytes{'A', 'G', 'S', 'C', 1};
    bytes.insert(bytes.end(), certificate.reference.begin(),
                 certificate.reference.end());
    for (int shift = 56; shift >= 0; shift -= 8)
        bytes.push_back(static_cast<std::uint8_t>(
            certificate.expires_at >> shift));
    bytes.insert(bytes.end(), certificate.credential_digest.begin(),
                 certificate.credential_digest.end());
    bytes.insert(bytes.end(), certificate.signature.ed25519.begin(),
                 certificate.signature.ed25519.end());
    bytes.insert(bytes.end(), certificate.signature.ml_dsa_65.begin(),
                 certificate.signature.ml_dsa_65.end());
    output = std::move(bytes);
    return true;
}

[[nodiscard]] inline bool decode_native_session_certificate(
    std::span<const std::uint8_t> bytes,
    NativeHopSessionCertificate& output)
{
    constexpr std::array<std::uint8_t, 5> magic{'A', 'G', 'S', 'C', 1};
    if (bytes.size() != native_session_certificate_size ||
        !std::equal(magic.begin(), magic.end(), bytes.begin()))
        return false;

    NativeHopSessionCertificate candidate{};
    std::size_t offset = 5;
    std::copy_n(bytes.begin() + offset, 32, candidate.reference.begin());
    offset += 32;
    for (unsigned i = 0; i < 8; ++i)
        candidate.expires_at =
            (candidate.expires_at << 8) | bytes[offset++];
    std::copy_n(bytes.begin() + offset, 32,
                candidate.credential_digest.begin());
    offset += 32;
    std::copy_n(bytes.begin() + offset,
                candidate.signature.ed25519.size(),
                candidate.signature.ed25519.begin());
    offset += candidate.signature.ed25519.size();
    std::copy_n(bytes.begin() + offset,
                candidate.signature.ml_dsa_65.size(),
                candidate.signature.ml_dsa_65.begin());

    std::vector<std::uint8_t> body{};
    if (!native_session_certificate_body(candidate, body))
        return false;
    output = std::move(candidate);
    return true;
}

[[nodiscard]] inline bool verify_native_session_certificate(
    const NativeHopSessionCertificate& certificate,
    const std::array<std::uint8_t, 32>& expected_digest,
    const crypto::HybridPublicKeys& issuer,
    std::uint64_t maximum_expiry,
    std::uint64_t now)
{
    if (now == 0 || certificate.expires_at <= now ||
        certificate.expires_at - now > 60 ||
        certificate.expires_at > maximum_expiry ||
        certificate.credential_digest != expected_digest)
        return false;

    std::vector<std::uint8_t> body{};
    return native_session_certificate_body(certificate, body) &&
        crypto::hybrid_verify(issuer, body, certificate.signature);
}

// Structural selection only. Returned identity/keys are never Trust.
[[nodiscard]] inline bool inspect_native_session_payload(
    std::span<const std::uint8_t> inner,
    NativeSessionPayloadInfo& output,
    std::array<std::uint8_t, 32>& digest)
{
    NativeAdmissionEnvelope ordinary{};
    if (decode_native_admission(inner, ordinary)) {
        SignedNativeAllocationContext allocation{};
        NativeInitiatorBinding owner{};
        if (!decode_signed_native_allocation(
                ordinary.allocation, allocation) ||
            !decode_native_initiator_wire(ordinary.initiator, owner) ||
            !native_intermediate_session_digest(allocation, owner, digest))
            return false;
        const auto& binding = allocation.expected_binding;
        output = NativeSessionPayloadInfo{
            binding.relay_id, binding.relay_instance_id,
            binding.circuit_id, binding.inventory_generation,
            binding.expires_at_unix_seconds, binding.direction,
            owner.initiator_id, owner.initiator_keys
        };
        return true;
    }

    NativeTerminalAdmission terminal{};
    if (!decode_native_terminal_admission(inner, terminal) ||
        !native_terminal_session_digest(
            terminal.authorization, terminal.ownership, digest))
        return false;
    const auto& binding = terminal.authorization.binding;
    output = NativeSessionPayloadInfo{
        binding.relay_id, binding.relay_instance_id,
        binding.circuit_id, binding.inventory_generation,
        binding.expires_at_unix_seconds, binding.direction,
        terminal.ownership.initiator_id,
        terminal.ownership.initiator_keys
    };
    return true;
}

struct NativeSessionAdmission {
    NativeHopSessionCertificate certificate{};
    std::vector<std::uint8_t> inner{};
};

[[nodiscard]] inline bool encode_native_session_admission(
    const NativeSessionAdmission& admission,
    std::vector<std::uint8_t>& output)
{
    NativeSessionPayloadInfo info{};
    std::array<std::uint8_t, 32> digest{};
    std::vector<std::uint8_t> certificate{};
    if (!inspect_native_session_payload(admission.inner, info, digest) ||
        digest != admission.certificate.credential_digest ||
        !encode_native_session_certificate(
            admission.certificate, certificate))
        return false;

    std::vector<std::uint8_t> bytes{'A', 'G', 'S', 'A', 1};
    for (const auto* field :
         std::array<const std::vector<std::uint8_t>*, 2>{
             &certificate, &admission.inner}) {
        const auto length = static_cast<std::uint32_t>(field->size());
        for (int shift = 24; shift >= 0; shift -= 8)
            bytes.push_back(static_cast<std::uint8_t>(length >> shift));
        bytes.insert(bytes.end(), field->begin(), field->end());
    }
    if (bytes.size() > ::aegis::protocol::max_payload_size)
        return false;
    output = std::move(bytes);
    return true;
}

[[nodiscard]] inline bool decode_native_session_admission(
    std::span<const std::uint8_t> bytes,
    NativeSessionAdmission& output)
{
    constexpr std::array<std::uint8_t, 5> magic{'A', 'G', 'S', 'A', 1};
    if (bytes.size() < 13 + native_session_certificate_size ||
        bytes.size() > ::aegis::protocol::max_payload_size ||
        !std::equal(magic.begin(), magic.end(), bytes.begin()))
        return false;

    std::size_t offset = 5;
    const auto field = [&](std::span<const std::uint8_t>& value) {
        if (bytes.size() - offset < 4)
            return false;
        std::uint32_t length{};
        for (unsigned i = 0; i < 4; ++i)
            length = (length << 8) | bytes[offset++];
        if (length == 0 || length > bytes.size() - offset)
            return false;
        value = bytes.subspan(offset, length);
        offset += length;
        return true;
    };

    std::span<const std::uint8_t> certificate{}, inner{};
    NativeSessionAdmission candidate{};
    if (!field(certificate) ||
        !decode_native_session_certificate(
            certificate, candidate.certificate) ||
        !field(inner) || offset != bytes.size())
        return false;

    candidate.inner.assign(inner.begin(), inner.end());
    std::vector<std::uint8_t> canonical{};
    if (!encode_native_session_admission(candidate, canonical) ||
        canonical.size() != bytes.size() ||
        !std::equal(canonical.begin(), canonical.end(), bytes.begin()))
        return false;
    output = std::move(candidate);
    return true;
}

// Verifies the Controller's hop-local session certificate against current,
// independently resolved local Trust. Existing admission verification must
// still authenticate ownership, handshake possession, and durable replay.
[[nodiscard]] inline bool verify_native_session_admission(
    std::span<const std::uint8_t> bytes,
    const NativeRelayTrustContext& trusted,
    std::uint64_t expected_circuit_id,
    std::uint64_t now,
    std::vector<std::uint8_t>& inner_output,
    std::array<std::uint8_t, 32>& reference_output)
{
    NativeSessionAdmission admission{};
    NativeSessionPayloadInfo info{};
    std::array<std::uint8_t, 32> digest{};
    if (!decode_native_session_admission(bytes, admission) ||
        !inspect_native_session_payload(admission.inner, info, digest) ||
        expected_circuit_id == 0 ||
        info.circuit_id != expected_circuit_id ||
        info.relay_id != trusted.relay_id ||
        info.relay_instance_id != trusted.relay_instance_id ||
        info.inventory_generation != trusted.inventory_generation ||
        !verify_native_session_certificate(
            admission.certificate, digest,
            trusted.allocation_issuer_keys, info.expires_at, now))
        return false;
    inner_output = std::move(admission.inner);
    reference_output = admission.certificate.reference;
    return true;
}

} // namespace aegis::control
