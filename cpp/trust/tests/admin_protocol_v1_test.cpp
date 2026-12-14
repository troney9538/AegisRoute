#include <aegis/trust/admin_protocol_v1.hpp>

#include <array>
#include <cstdint>
#include <iostream>
#include <span>

using namespace aegis::trust;

int main()
{
    int passed = 0;
    int failed = 0;

    auto check = [&](bool condition, const char* name) {
        std::cout << (condition ? "PASS: " : "FAIL: ")
                  << name << '\n';
        condition ? ++passed : ++failed;
    };

    const std::array<std::uint8_t, 12> valid_status{
        0x41, 0x47, 0x54, 0x31,
        0x01, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00
    };

    AdminFrameHeaderV1 parsed{};

    auto parse = [&](const auto& bytes) {
        return parse_admin_frame_header_v1(bytes, parsed);
    };

    check(parse(valid_status) == AdminFrameResultV1::valid,
          "Valid status frame");

    check(parsed.operation == AdminRequestTypeV1::status &&
          parsed.payload_length == 0,
          "Valid status fields");

    auto frame = valid_status;
    frame[0] = 0;

    check(parse(frame) == AdminFrameResultV1::invalid_magic,
          "Invalid magic rejected");

    frame = valid_status;
    frame[4] = 2;

    check(parse(frame) == AdminFrameResultV1::unsupported_version,
          "Unsupported version rejected");

    frame = valid_status;
    frame[5] = 99;

    check(parse(frame) == AdminFrameResultV1::invalid_operation,
          "Unknown operation rejected");

    frame = valid_status;
    frame[6] = 1;

    check(parse(frame) == AdminFrameResultV1::invalid_flags,
          "Reserved flags rejected");

    frame = valid_status;
    frame[7] = 1;

    check(parse(frame) == AdminFrameResultV1::invalid_flags,
          "Second reserved byte rejected");

    frame = valid_status;
    frame[11] = 1;

    check(parse(frame) == AdminFrameResultV1::invalid_length,
          "Status payload rejected");

    frame = valid_status;
    frame[5] = 2;

    check(parse(frame) == AdminFrameResultV1::invalid_length,
          "Empty credential payload rejected");

    frame[8] = 0x00;
    frame[9] = 0x01;
    frame[10] = 0x00;
    frame[11] = 0x01;

    check(parse(frame) == AdminFrameResultV1::invalid_length,
          "Oversized payload rejected");

    frame[8] = 0x00;
    frame[9] = 0x01;
    frame[10] = 0x00;
    frame[11] = 0x00;

    check(parse(frame) == AdminFrameResultV1::valid &&
          parsed.payload_length == 65536,
          "Maximum payload accepted");

    frame = valid_status;
    frame[5] = 3;
    frame[11] = 1;

    check(parse(frame) == AdminFrameResultV1::valid &&
          parsed.operation == AdminRequestTypeV1::rotate_credential,
          "Rotate operation accepted");

    frame[5] = 4;

    check(parse(frame) == AdminFrameResultV1::valid &&
          parsed.operation == AdminRequestTypeV1::revoke_reporter,
          "Revoke operation accepted");

    check(parse(std::span<const std::uint8_t>(
              valid_status.data(), 11)) ==
          AdminFrameResultV1::invalid_length,
          "Truncated header rejected");

    check(parsed.payload_length == 0,
          "Failed parse clears output");

    std::cout << "\nResults: "
              << passed << " passed, "
              << failed << " failed\n";

    return failed == 0 ? 0 : 1;
}
