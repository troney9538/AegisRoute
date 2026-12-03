#pragma once

#include "relay_inventory_stream_v1.hpp"

#include <aegis/control/health_report_coordinator_v3.hpp>
#include <aegis/control/health_report_decode_v3.hpp>

namespace aegis::control {

[[nodiscard]] inline HealthReportCoordinatorResultV2 read_signed_health_report_v3(
    int fd,
    HealthReportCoordinatorV3& coordinator,
    std::chrono::steady_clock::time_point deadline)
{
    using Result = HealthReportCoordinatorResultV2;

    std::vector<std::uint8_t> frame{};
    if (!read_relay_inventory_frame_v1(
            fd, frame, deadline, max_health_report_bytes_v3))
        return Result::rejected;

    crypto::HybridSignature signature{};
    auto bytes = std::span<const std::uint8_t>{frame}.subspan(
        RelayInventoryLengthV1{}.size());
    std::copy_n(bytes.begin(), signature.ed25519.size(), signature.ed25519.begin());
    bytes = bytes.subspan(signature.ed25519.size());
    std::copy_n(bytes.begin(), signature.ml_dsa_65.size(), signature.ml_dsa_65.begin());
    bytes = bytes.subspan(signature.ml_dsa_65.size());

    SignedHealthReportFieldsV3 fields{};
    if (!decode_health_report_message_v3(bytes, fields))
        return Result::rejected;

    const auto unix_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    if (unix_ms <= 0)
        return Result::rejected;

    // The signed reporter ID selects the credential. The coordinator verifies
    // both signatures, relay scope, active instance, freshness, and replay state.
    return coordinator.process(
        fields, signature, fields.health.reporter_id,
        static_cast<std::uint64_t>(unix_ms), std::chrono::steady_clock::now());
}

} // namespace aegis::control
