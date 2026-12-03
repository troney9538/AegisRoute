#pragma once

#include <aegis/control/health_report_message.hpp>
#include <aegis/crypto/hybrid_signature.hpp>

#include <array>

namespace aegis::control {

using RelayProbeNonceV1 = std::array<std::uint8_t, 32>;

[[nodiscard]] inline bool encode_relay_probe_message_v1(
    std::string_view relay_id,
    std::string_view instance_id,
    const RelayProbeNonceV1& nonce,
    std::vector<std::uint8_t>& output)
{
    constexpr std::size_t max_identity_bytes = 128;
    if (relay_id.empty() || relay_id.size() > max_identity_bytes ||
        instance_id.empty() || instance_id.size() > max_identity_bytes)
        return false;

    std::vector<std::uint8_t> bytes{};
    if (!detail::append_string(bytes, "AegisRoute/RelayProbe/v1") ||
        !detail::append_string(bytes, relay_id) ||
        !detail::append_string(bytes, instance_id))
        return false;

    bytes.insert(bytes.end(), nonce.begin(), nonce.end());
    output = std::move(bytes);
    return true;
}

} // namespace aegis::control
