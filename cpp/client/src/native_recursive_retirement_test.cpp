#include <aegis/protocol/recursive_retirement.hpp>

#include <cstdlib>
#include <iostream>
#include <vector>

using namespace aegis::protocol;

namespace {

unsigned passed{0};

void require(bool condition, const char* description)
{
    if (!condition) {
        std::cerr << "FAIL: "
                  << description << '\n';
        std::exit(EXIT_FAILURE);
    }

    ++passed;

    std::cout << "PASS: "
              << description << '\n';
}

Cell retirement(std::uint64_t id)
{
    Cell cell{};

    cell.header.protocol_version =
        hybrid_protocol_version;

    cell.header.message_type =
        MessageType::circuit_destroy;

    cell.header.circuit_id = id;
    cell.header.sequence_number = 1;

    // Synthetic MAC bytes for framing tests only.
    cell.payload.assign(32, 0xA5);

    return cell;
}

void test_chain(unsigned count)
{
    std::vector<std::uint8_t> nested{};

    for (unsigned i = count; i > 0; --i) {
        RecursiveRetirementEnvelope envelope{};

        envelope.local = retirement(1000 + i);
        envelope.downstream = nested;

        require(
            serialize_recursive_retirement(
                envelope, nested),
            "Retirement layer serialized");
    }

    for (unsigned i = 1; i <= count; ++i) {
        RecursiveRetirementEnvelope decoded{};

        require(
            deserialize_recursive_retirement(
                nested, decoded),
            "Retirement layer decoded");

        require(
            decoded.local.header.circuit_id ==
                1000 + i,
            "Independent hop-local ID preserved");

        require(
            decoded.downstream.empty() ==
                (i == count),
            "Terminal and intermediate framing distinct");

        nested = std::move(decoded.downstream);
    }

    require(
        nested.empty(),
        "All retirement layers consumed");
}

} // namespace

int main()
{
    test_chain(3);
    test_chain(4);

    RecursiveRetirementEnvelope envelope{};

    envelope.local = retirement(12345);
    envelope.downstream.assign(128, 0x37);

    std::vector<std::uint8_t> wire{};

    require(
        serialize_recursive_retirement(
            envelope, wire),
        "Valid retirement envelope encoded");

    RecursiveRetirementEnvelope decoded{};

    require(
        deserialize_recursive_retirement(
            wire, decoded),
        "Valid retirement envelope decoded");

    require(
        decoded.downstream == envelope.downstream,
        "Opaque downstream bytes preserved");

    for (unsigned scenario = 0;
         scenario < 7; ++scenario) {

        auto bad = envelope;

        switch (scenario) {
        case 0:
            bad.local.header.circuit_id = 0;
            break;
        case 1:
            bad.local.header.sequence_number = 0;
            break;
        case 2:
            bad.local.header.protocol_version = 1;
            break;
        case 3:
            bad.local.header.flags = 1;
            break;
        case 4:
            bad.local.payload.resize(31);
            break;
        case 5:
            bad.local.payload.resize(33);
            break;
        case 6:
            bad.local.header.message_type =
                MessageType::relay_data;
            break;
        }

        std::vector<std::uint8_t> rejected{1, 2, 3};

        require(
            !serialize_recursive_retirement(
                bad, rejected),
            "Invalid local retirement rejected");

        require(
            rejected.empty(),
            "Failed serialization clears output");
    }

    for (unsigned scenario = 0;
         scenario < 6; ++scenario) {

        auto bad = wire;

        switch (scenario) {
        case 0:
            bad[0] ^= 1;
            break;
        case 1:
            bad[1] ^= 1;
            break;
        case 2:
            bad[2] = 0xFF;
            break;
        case 3:
            bad[5] ^= 1;
            break;
        case 4:
            bad.resize(5);
            break;
        case 5:
            bad.resize(
                recursive_retirement_prefix_size +
                header_size + 31);
            break;
        }

        require(
            !deserialize_recursive_retirement(
                bad, decoded),
            "Malformed retirement wire rejected");

        require(
            decoded.local.payload.empty() &&
            decoded.downstream.empty(),
            "Failed decoding clears output");
    }

    envelope.downstream.resize(
        max_payload_size -
        recursive_retirement_prefix_size -
        header_size - 32);

    require(
        serialize_recursive_retirement(
            envelope, wire) &&
        wire.size() == max_payload_size,
        "Maximum bounded retirement envelope accepted");

    require(
        deserialize_recursive_retirement(
            wire, decoded),
        "Maximum bounded retirement envelope decoded");

    wire.push_back(0);

    require(
        !deserialize_recursive_retirement(
            wire, decoded),
        "Oversized retirement envelope rejected");

    envelope.downstream.push_back(0);

    require(
        !serialize_recursive_retirement(
            envelope, wire),
        "Oversized retirement serialization rejected");

    std::cout << "Assertions passed: "
              << passed << '\n';

    return EXIT_SUCCESS;
}
