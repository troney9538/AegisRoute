#include <aegis/protocol/encrypted_retirement.hpp>
#include "native_circuit_data.hpp"

#include <openssl/rand.h>

#include <cstdlib>
#include <iostream>
#include <string_view>

using namespace aegis;
using namespace aegis::crypto;
using namespace aegis::protocol;
using namespace aegis::client;

namespace {

unsigned assertions{};

void require(bool condition, std::string_view description)
{
    if (!condition) {
        std::cerr << "FAIL: " << description << '\n';
        std::exit(EXIT_FAILURE);
    }

    ++assertions;
    std::cout << "PASS: " << description << '\n';
}

struct TestPeer {
    std::string relay_id;
    common::CircuitId circuit_id{};
    HopKey key{};
    common::SequenceNumber last_sequence{};
};

bool open_data(
    TestPeer& peer,
    const Cell& cell,
    std::vector<std::uint8_t>& plaintext)
{
    if (cell.header.protocol_version !=
            hybrid_protocol_version ||
        cell.header.message_type != MessageType::relay_data ||
        cell.header.circuit_id != peer.circuit_id ||
        cell.header.sequence_number == 0 ||
        cell.header.sequence_number <= peer.last_sequence) {
        return false;
    }

    OnionLayer layer{};

    if (!deserialize_onion_layer(cell.payload, layer) ||
        layer.nonce !=
            make_cell_nonce(cell.header.sequence_number)) {
        return false;
    }

    const auto aad = make_cell_aad(
        cell.header.protocol_version,
        cell.header.circuit_id,
        cell.header.sequence_number,
        peer.relay_id);

    if (!onion_layer_decrypt(
            peer.key, layer, aad, plaintext)) {
        return false;
    }

    peer.last_sequence = cell.header.sequence_number;

    return true;
}


void test_invalid_ownership()
{
    for (unsigned scenario = 0; scenario < 4; ++scenario) {
        std::vector<NativeDataHop> hops{};

        for (unsigned i = 0; i < 3; ++i) {
            NativeDataHop hop{};
            hop.relay_id = "relay-" + std::to_string(i);
            hop.circuit_id = 1000 + i;

            require(
                RAND_bytes(
                    hop.key.data(),
                    static_cast<int>(hop.key.size())) == 1,
                "Independent ownership test key generated");

            hops.push_back(std::move(hop));
        }

        switch (scenario) {
        case 0:
            hops[1].circuit_id = hops[0].circuit_id;
            break;
        case 1:
            hops[1].relay_id = hops[0].relay_id;
            break;
        case 2:
            std::copy_n(
                hops[0].key.data(),
                hops[0].key.size(),
                hops[1].key.data());
            break;
        case 3:
            hops[1].key.clear();
            break;
        }

        NativeCircuitData circuit{};

        require(
            !circuit.initialize(std::move(hops)),
            "Invalid native hop ownership rejected");

        require(
            !circuit.active() && circuit.hop_count() == 0,
            "Rejected ownership leaves no active circuit");
    }

    HopKey key{};

    require(
        RAND_bytes(
            key.data(),
            static_cast<int>(key.size())) == 1,
        "Retirement test key generated");

    Cell retirement{};

    require(
        build_authenticated_retirement(
            1000, 1, "relay-0", key, retirement),
        "Valid retirement constructed");

    retirement.header.sequence_number = 0;

    RetirementMac mac{};

    require(
        !calculate_retirement_mac(
            retirement, "relay-0", key, mac),
        "Zero-sequence retirement MAC generation rejected");

    require(
        !verify_authenticated_retirement(
            retirement, "relay-0", key),
        "Zero-sequence retirement verification rejected");

    key.clear();
}

void run_circuit(std::size_t count, bool encrypted = false)
{
    std::cout << "\n=== "
              << count
              << "-HOP NATIVE CRYPTOGRAPHIC CIRCUIT ===\n";

    std::vector<NativeDataHop> hops{};
    std::vector<TestPeer> peers{};

    for (std::size_t i = 0; i < count; ++i) {
        NativeDataHop hop{};

        hop.relay_id =
            std::string(1, static_cast<char>('A' + i)) + "2";

        hop.circuit_id = 10001 + i * 1000;

        require(
            RAND_bytes(
                hop.key.data(),
                static_cast<int>(hop.key.size())) == 1,
            "Independent test hop key generated");

        TestPeer peer{};

        peer.relay_id = hop.relay_id;
        peer.circuit_id = hop.circuit_id;

        std::copy_n(
            hop.key.data(),
            hop.key.size(),
            peer.key.data());

        peers.push_back(std::move(peer));
        hops.push_back(std::move(hop));
    }

    NativeCircuitData circuit{};

    require(
        circuit.initialize(std::move(hops)),
        "Native circuit owns independent hop keys");

    require(circuit.active(), "Circuit data state active");
    require(circuit.hop_count() == count, "Hop count preserved");

    require(
        circuit.maximum_plaintext() ==
            max_payload_size -
                count * onion_layer_header_size,
        "Nested encryption overhead accounted for");

    for (unsigned packet = 0; packet < 16; ++packet) {
        std::vector<std::uint8_t> original(4096);

        require(
            RAND_bytes(
                original.data(),
                static_cast<int>(original.size())) == 1,
            "Random application test payload generated");

        Cell entry{};

        require(
            circuit.build_data(original, entry),
            "Native encrypted data cell constructed");

        require(
            entry.header.sequence_number == packet + 1,
            "Monotonic data sequence preserved");

        if (packet == 0) {
            std::vector<std::uint8_t> rejected{};

            auto bad = entry;
            bad.payload.back() ^= 1;

            require(
                !open_data(peers[0], bad, rejected),
                "Modified ciphertext rejected");

            bad = entry;
            bad.payload[0] ^= 1;

            require(
                !open_data(peers[0], bad, rejected),
                "Modified nonce rejected");

            bad = entry;
            ++bad.header.circuit_id;

            require(
                !open_data(peers[0], bad, rejected),
                "Wrong circuit identifier rejected");

            bad = entry;
            ++bad.header.sequence_number;

            require(
                !open_data(peers[0], bad, rejected),
                "Modified sequence rejected");

            bad = entry;
            bad.header.protocol_version = version;

            require(
                !open_data(peers[0], bad, rejected),
                "Protocol downgrade rejected");

            require(
                peers[0].last_sequence == 0,
                "Rejected data does not consume sequence");
        }

        Cell current = entry;

        for (std::size_t i = 0; i < count; ++i) {
            const auto wire = serialize_cell(current);

            require(
                wire.success(),
                "Hop data serialized");

            Cell received{};

            const auto parsed =
                deserialize_cell(wire.bytes, received);

            require(
                parsed.success() &&
                parsed.bytes_consumed == wire.bytes.size(),
                "Hop wire decoded exactly");

            std::vector<std::uint8_t> plaintext{};

            require(
                open_data(peers[i], received, plaintext),
                "Independent hop authenticates and removes layer");

            std::vector<std::uint8_t> replay{};

            require(
                !open_data(peers[i], received, replay),
                "Authenticated data replay rejected");

            if (i + 1 < count) {
                require(
                    plaintext != original,
                    "Intermediate relay cannot recover application payload");

                current.header.circuit_id =
                    peers[i + 1].circuit_id;

                current.payload = std::move(plaintext);
            } else {
                require(
                    plaintext == original,
                    "Terminal payload integrity verified");

                OPENSSL_cleanse(
                    plaintext.data(), plaintext.size());
            }
        }

        OPENSSL_cleanse(original.data(), original.size());
    }

    Cell invalid{};

    std::vector<std::uint8_t> oversized(
        circuit.maximum_plaintext() + 1U, 0x55);

    require(
        !circuit.build_data(oversized, invalid),
        "Oversized nested data rejected");

    require(
        circuit.last_sequence() == 16,
        "Rejected input does not consume encryption sequence");

    std::vector<std::uint8_t> maximum(
        circuit.maximum_plaintext(), 0x42);

    Cell largest{};

    require(
        circuit.build_data(maximum, largest),
        "Maximum usable nested plaintext encrypted");

    require(
        largest.payload.size() == max_payload_size,
        "Maximum wire payload ceiling preserved");

    for (std::size_t i = 0; i < count; ++i) {
        std::vector<std::uint8_t> plaintext{};

        require(
            open_data(peers[i], largest, plaintext),
            "Maximum-sized hop layer authenticated");

        if (i + 1 < count) {
            largest.header.circuit_id =
                peers[i + 1].circuit_id;

            largest.payload = std::move(plaintext);
        } else {
            require(
                plaintext == maximum,
                "Maximum-sized payload recovered intact");
        }
    }


    if (encrypted) {
        std::vector<std::uint8_t> nested{};
        common::SequenceNumber sequence{};

        require(
            circuit.prepare_encrypted_retirement(
                nested, sequence),
            "Encrypted retirement chain constructed");

        require(
            sequence == 18,
            "Retirement shares monotonic data sequence");

        require(
            !circuit.active() &&
            circuit.hop_count() == 0,
            "Encrypted retirement releases client keys");

        Cell current{};

        current.header.protocol_version =
            hybrid_protocol_version;

        current.header.message_type =
            MessageType::circuit_retire;

        current.header.circuit_id =
            peers.front().circuit_id;

        current.header.sequence_number = sequence;
        current.payload = std::move(nested);

        for (std::size_t i = 0; i < count; ++i) {
            RecursiveRetirementEnvelope decoded{};

            for (unsigned scenario = 0;
                 scenario < 7; ++scenario) {

                auto bad = current;

                switch (scenario) {
                case 0:
                    bad.payload.back() ^= 1;
                    break;
                case 1:
                    bad.payload.front() ^= 1;
                    break;
                case 2:
                    ++bad.header.circuit_id;
                    break;
                case 3:
                    ++bad.header.sequence_number;
                    break;
                case 4:
                    bad.header.protocol_version = version;
                    break;
                case 5:
                    bad.header.message_type =
                        MessageType::relay_data;
                    break;
                case 6:
                    bad.header.flags = 1;
                    break;
                }

                require(
                    !open_encrypted_retirement(
                        bad,
                        peers[i].relay_id,
                        peers[i].key,
                        decoded),
                    "Altered encrypted retirement rejected");

                require(
                    decoded.local.payload.empty() &&
                    decoded.downstream.empty(),
                    "Rejected retirement clears output");
            }

            require(
                !open_encrypted_retirement(
                    current,
                    peers[(i + 1) % count].relay_id,
                    peers[(i + 1) % count].key,
                    decoded),
                "Wrong hop cannot authenticate retirement");

            const auto wire = serialize_cell(current);

            require(
                wire.success(),
                "Encrypted retirement wire serialized");

            Cell received{};

            const auto parsed =
                deserialize_cell(wire.bytes, received);

            require(
                parsed.success() &&
                parsed.bytes_consumed == wire.bytes.size(),
                "Encrypted retirement wire decoded exactly");

            require(
                open_encrypted_retirement(
                    received,
                    peers[i].relay_id,
                    peers[i].key,
                    decoded),
                "Independent hop authenticates retirement");

            require(
                decoded.local.header.circuit_id ==
                    peers[i].circuit_id,
                "Authenticated hop-local ID preserved");

            require(
                decoded.local.header.sequence_number >
                    peers[i].last_sequence,
                "Retirement follows previous data sequence");

            require(
                decoded.downstream.empty() ==
                    (i + 1 == count),
                "Terminal retirement chain validated");

            if (i + 1 < count) {
                current.header.circuit_id =
                    peers[i + 1].circuit_id;

                current.payload =
                    std::move(decoded.downstream);
            }

            peers[i].key.clear();
        }

        std::vector<std::uint8_t> rejected{1};
        common::SequenceNumber rejected_sequence{99};

        require(
            !circuit.prepare_encrypted_retirement(
                rejected, rejected_sequence),
            "Retired client cannot construct another chain");

        require(
            rejected.empty() && rejected_sequence == 0,
            "Repeated retirement clears output");

        require(
            !circuit.build_data(maximum, invalid),
            "Retired circuit cannot send further data");

        return;
    }

    std::vector<Cell> retirements{};

    require(
        circuit.prepare_retirement(retirements),
        "Authenticated retirement controls generated");

    require(
        retirements.size() == count,
        "Retirement generated for every hop");

    require(!circuit.active(), "Retired client state inactive");
    require(circuit.hop_count() == 0, "Owned hop keys released");

    for (std::size_t i = 0; i < count; ++i) {
        const auto& retirement = retirements[i];

        require(
            verify_authenticated_retirement(
                retirement,
                peers[i].relay_id,
                peers[i].key),
            "Correct retirement MAC authenticated");

        auto modified = retirement;
        modified.payload[0] ^= 1;

        require(
            !verify_authenticated_retirement(
                modified,
                peers[i].relay_id,
                peers[i].key),
            "Modified retirement MAC rejected");

        modified = retirement;
        ++modified.header.sequence_number;

        require(
            !verify_authenticated_retirement(
                modified,
                peers[i].relay_id,
                peers[i].key),
            "Modified retirement sequence rejected");

        modified = retirement;
        ++modified.header.circuit_id;

        require(
            !verify_authenticated_retirement(
                modified,
                peers[i].relay_id,
                peers[i].key),
            "Modified retirement circuit rejected");

        require(
            !verify_authenticated_retirement(
                retirement,
                peers[(i + 1) % count].relay_id,
                peers[(i + 1) % count].key),
            "Retirement cannot authenticate at another hop");

        const auto wire = serialize_cell(retirement);

        require(
            wire.success(),
            "Authenticated retirement serialized");

        Cell decoded{};

        require(
            deserialize_cell(wire.bytes, decoded).success() &&
            verify_authenticated_retirement(
                decoded,
                peers[i].relay_id,
                peers[i].key),
            "Retirement wire round trip authenticated");

        peers[i].key.clear();
    }

    require(
        !circuit.build_data(maximum, invalid),
        "Retired circuit cannot encrypt more data");

    require(
        !circuit.initialize({}),
        "Retired circuit cannot be reinitialized");
}

} // namespace

int main()
{
    test_invalid_ownership();
    run_circuit(3);
    run_circuit(4);
    run_circuit(3, true);
    run_circuit(4, true);

    std::cout << "\nAssertions passed: "
              << assertions << '\n';

    return EXIT_SUCCESS;
}
