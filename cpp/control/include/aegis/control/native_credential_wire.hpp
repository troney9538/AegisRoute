#pragma once

#include <aegis/control/native_credential_set.hpp>

namespace aegis::control {

inline constexpr std::array<std::uint8_t, 5>
    native_credential_wire_magic{'A', 'G', 'C', 'W', 2};

inline constexpr std::size_t native_credential_signature_size =
    crypto::HybridSignature{}.ed25519.size() +
    crypto::HybridSignature{}.ml_dsa_65.size();

inline constexpr std::size_t max_native_credential_wire_size =
    5 + 262144 + native_credential_signature_size;

namespace credential_wire_detail {

class Reader final {
public:
    explicit Reader(std::span<const std::uint8_t> bytes)
        : bytes_(bytes) {}

    [[nodiscard]] bool prefix(std::string_view domain)
    {
        if (bytes_.size() - position_ < domain.size() + 1 ||
            !std::equal(domain.begin(), domain.end(),
                        bytes_.begin() + position_) ||
            bytes_[position_ + domain.size()] != 0)
            return false;
        position_ += domain.size() + 1;
        return true;
    }

    [[nodiscard]] bool u8(std::uint8_t& value)
    {
        if (position_ == bytes_.size())
            return false;
        value = bytes_[position_++];
        return true;
    }

    [[nodiscard]] bool u64(std::uint64_t& value)
    {
        if (bytes_.size() - position_ < 8)
            return false;
        value = 0;
        for (unsigned i = 0; i < 8; ++i)
            value = (value << 8) | bytes_[position_++];
        return true;
    }

    [[nodiscard]] bool field(
        std::span<const std::uint8_t>& value,
        std::size_t maximum = 262144)
    {
        if (bytes_.size() - position_ < 4)
            return false;
        std::uint32_t length{};
        for (unsigned i = 0; i < 4; ++i)
            length = (length << 8) | bytes_[position_++];
        if (length == 0 || length > maximum ||
            length > bytes_.size() - position_)
            return false;
        value = bytes_.subspan(position_, length);
        position_ += length;
        return true;
    }

    [[nodiscard]] bool text(std::string& value)
    {
        std::span<const std::uint8_t> field_bytes{};
        if (!field(field_bytes, 128))
            return false;
        value.assign(field_bytes.begin(), field_bytes.end());
        return native_credential_identifier(value);
    }

    template<typename Array>
    [[nodiscard]] bool fixed(Array& value)
    {
        std::span<const std::uint8_t> field_bytes{};
        if (!field(field_bytes, value.size()) ||
            field_bytes.size() != value.size())
            return false;
        std::copy(field_bytes.begin(), field_bytes.end(), value.begin());
        return true;
    }

    [[nodiscard]] bool done() const noexcept
    {
        return position_ == bytes_.size();
    }

private:
    std::span<const std::uint8_t> bytes_;
    std::size_t position_{};
};

} // namespace credential_wire_detail

[[nodiscard]] inline bool encode_native_credential_wire(
    const NativeCredentialSet& set,
    std::vector<std::uint8_t>& output)
{
    std::vector<std::uint8_t> body{};
    if (!encode_native_credential_set_body(set, body))
        return false;

    std::vector<std::uint8_t> wire(
        native_credential_wire_magic.begin(),
        native_credential_wire_magic.end());
    wire.insert(wire.end(), body.begin(), body.end());
    wire.insert(wire.end(), set.signature.ed25519.begin(),
                set.signature.ed25519.end());
    wire.insert(wire.end(), set.signature.ml_dsa_65.begin(),
                set.signature.ml_dsa_65.end());

    if (wire.size() > max_native_credential_wire_size)
        return false;
    output = std::move(wire);
    return true;
}

// Strict decoding is not authentication. Callers must subsequently verify
// the complete set against independently provisioned session and Trust.
[[nodiscard]] inline bool decode_native_credential_wire(
    std::span<const std::uint8_t> wire,
    NativeCredentialSet& output)
{
    if (wire.size() <=
            native_credential_wire_magic.size() +
                native_credential_signature_size ||
        wire.size() > max_native_credential_wire_size ||
        !std::equal(
            native_credential_wire_magic.begin(),
            native_credential_wire_magic.end(), wire.begin()))
        return false;

    const auto body_size = wire.size() -
        native_credential_wire_magic.size() -
        native_credential_signature_size;

    credential_wire_detail::Reader reader{
        wire.subspan(native_credential_wire_magic.size(), body_size)
    };
    NativeCredentialSet candidate{};
    std::uint8_t direction{}, count{};

    if (!reader.prefix("AegisRoute/NativeCredentialSet/v2") ||
        !reader.text(candidate.session_id) ||
        !reader.text(candidate.initiator_id) ||
        !reader.fixed(candidate.initiator_keys.ed25519) ||
        !reader.fixed(candidate.initiator_keys.ml_dsa_65) ||
        !reader.u8(direction) ||
        !reader.u64(candidate.inventory_generation) ||
        !reader.u64(candidate.expires_at) ||
        !reader.fixed(candidate.delivery_nonce) ||
        !reader.u8(count) || count < 2 || count > 3)
        return false;

    candidate.direction =
        static_cast<ExtensionGrantDirection>(direction);

    for (std::uint8_t i = 0; i < count; ++i) {
        NativeIntermediateCredential hop{};
        std::span<const std::uint8_t> allocation{}, ownership{}, grant{};
        if (!reader.field(allocation, max_native_allocation_wire_size) ||
            !decode_signed_native_allocation(allocation, hop.allocation) ||
            !reader.field(ownership, max_native_initiator_wire_size) ||
            !decode_native_initiator_wire(ownership, hop.ownership) ||
            !reader.field(grant, 8192) ||
            !decode_signed_extension_grant_v1(grant, hop.grant))
            return false;
        std::span<const std::uint8_t> certificate_wire{};
        NativeHopSessionCertificate certificate{};
        if (!reader.field(
                certificate_wire, native_session_certificate_size) ||
            !decode_native_session_certificate(
                certificate_wire, certificate))
            return false;
        candidate.session_certificates.push_back(std::move(certificate));
        candidate.intermediates.push_back(std::move(hop));
    }

    std::span<const std::uint8_t> terminal_certificate_wire{};
    NativeHopSessionCertificate terminal_certificate{};
    if (!reader.field(
            terminal_certificate_wire, native_session_certificate_size) ||
        !decode_native_session_certificate(
            terminal_certificate_wire, terminal_certificate))
        return false;
    candidate.session_certificates.push_back(
        std::move(terminal_certificate));

    std::span<const std::uint8_t> terminal{}, owner_body{};
    if (!reader.field(terminal, max_native_terminal_wire_size) ||
        !decode_native_terminal_wire(terminal, candidate.terminal) ||
        !reader.field(owner_body, 65536))
        return false;

    credential_wire_detail::Reader owner{owner_body};
    std::span<const std::uint8_t> terminal_binding{};
    std::vector<std::uint8_t> expected_terminal{};
    if (!owner.prefix("AegisRoute/NativeTerminalInitiatorBinding/v1") ||
        !owner.field(terminal_binding, 8192) ||
        !encode_native_terminal_binding(
            candidate.terminal.binding, expected_terminal) ||
        terminal_binding.size() != expected_terminal.size() ||
        !std::equal(
            terminal_binding.begin(), terminal_binding.end(),
            expected_terminal.begin()) ||
        !owner.text(candidate.terminal_ownership.initiator_id) ||
        !owner.fixed(
            candidate.terminal_ownership.initiator_keys.ed25519) ||
        !owner.fixed(
            candidate.terminal_ownership.initiator_keys.ml_dsa_65) ||
        !owner.done() ||
        !reader.fixed(candidate.terminal_ownership.signature.ed25519) ||
        !reader.fixed(candidate.terminal_ownership.signature.ml_dsa_65) ||
        !reader.done())
        return false;

    candidate.terminal_ownership.terminal = candidate.terminal.binding;
    auto signature = wire.last(native_credential_signature_size);
    std::copy_n(
        signature.begin(), candidate.signature.ed25519.size(),
        candidate.signature.ed25519.begin());
    signature = signature.subspan(candidate.signature.ed25519.size());
    std::copy(
        signature.begin(), signature.end(),
        candidate.signature.ml_dsa_65.begin());

    std::vector<std::uint8_t> canonical{};
    if (!encode_native_credential_wire(candidate, canonical) ||
        canonical.size() != wire.size() ||
        !std::equal(canonical.begin(), canonical.end(), wire.begin()))
        return false;

    output = std::move(candidate);
    return true;
}

} // namespace aegis::control
