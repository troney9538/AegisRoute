#include "native_client_establishment.hpp"

#include <openssl/rand.h>

#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

using namespace aegis::client;

namespace {

unsigned passed{0};

void require(bool result, const char* description)
{
    if (!result) {
        std::cerr << "FAIL: " << description << '\n';
        std::exit(EXIT_FAILURE);
    }

    ++passed;
    std::cout << "PASS: " << description << '\n';
}

std::vector<NativeClientHopPlan> make_plan(
    std::size_t count)
{
    std::vector<NativeClientHopPlan> plan{};

    for (std::size_t i = 0; i < count; ++i) {
        NativeClientHopPlan hop{};

        hop.relay_id = "relay-" + std::to_string(i);
        hop.circuit_id = 10001 + i * 1000;
        hop.terminal = i + 1 == count;

        if (i != 0)
            hop.incoming_grant = {1, 2, 3, 4};

        plan.push_back(std::move(hop));
    }

    return plan;
}

// Synthetic handshake results test client ownership only.
// These are not substitutes for real signed admission.
bool make_keys(
    std::span<const NativeClientHopPlan> plan,
    std::vector<NativeDataHop>& output)
{
    for (const auto& item : plan) {
        NativeDataHop hop{};

        hop.relay_id = item.relay_id;
        hop.circuit_id = item.circuit_id;

        if (RAND_bytes(
                hop.key.data(),
                static_cast<int>(hop.key.size())) != 1) {
            return false;
        }

        output.push_back(std::move(hop));
    }

    return true;
}

void test_plan(std::size_t count)
{
    const auto plan = make_plan(count);

    require(
        valid_native_client_plan(plan),
        "Valid native route plan accepted");

    NativeClientEstablishedCircuit circuit{};

    require(
        circuit.establish(plan, make_keys),
        "Established hop keys transferred to data owner");

    require(
        circuit.active(),
        "Complete circuit becomes active");

    require(
        circuit.data().hop_count() == count,
        "All hop keys retained");

    require(
        !circuit.establish(plan, make_keys),
        "Active circuit cannot be initialized again");

    for (unsigned scenario = 0; scenario < 8; ++scenario) {
        auto bad = plan;

        switch (scenario) {
        case 0:
            bad[1].circuit_id = bad[0].circuit_id;
            break;
        case 1:
            bad[1].relay_id = bad[0].relay_id;
            break;
        case 2:
            bad[1].incoming_grant.clear();
            break;
        case 3:
            bad[0].incoming_grant = {1};
            break;
        case 4:
            bad[0].terminal = true;
            break;
        case 5:
            bad.back().terminal = false;
            break;
        case 6:
            bad[1].circuit_id = 0;
            break;
        case 7:
            bad[1].incoming_grant.resize(4609);
            break;
        }

        require(
            !valid_native_client_plan(bad),
            "Malformed route plan rejected");

        NativeClientEstablishedCircuit rejected{};

        bool called = false;

        require(
            !rejected.establish(
                bad,
                [&](auto, auto&) {
                    called = true;
                    return true;
                }),
            "Invalid plan cannot establish circuit");

        require(
            !called && !rejected.active(),
            "Invalid plan rejected before handshake");

        require(
            !rejected.establish(plan, make_keys),
            "Failed circuit cannot be reused");
    }

    NativeClientEstablishedCircuit partial{};

    require(
        !partial.establish(
            plan,
            [](auto route, auto& output) {
                return make_keys(
                    route.first(route.size() - 1),
                    output);
            }),
        "Incomplete establishment rejected");

    require(
        !partial.active(),
        "Incomplete circuit remains inactive");

    NativeClientEstablishedCircuit wrong_mapping{};

    require(
        !wrong_mapping.establish(
            plan,
            [](auto route, auto& output) {
                if (!make_keys(route, output))
                    return false;

                output.back().circuit_id ^= 1U;
                return true;
            }),
        "Incorrect established circuit mapping rejected");

    NativeClientEstablishedCircuit failed_transport{};

    require(
        !failed_transport.establish(
            plan,
            [](auto route, auto& output) {
                if (!make_keys(route.first(1), output))
                    return false;

                return false;
            }),
        "Partial transport failure rejected");

    require(
        !failed_transport.active(),
        "Transport failure leaves no active data circuit");

    NativeClientEstablishedCircuit exception_case{};

    require(
        !exception_case.establish(
            plan,
            [](auto, auto&) -> bool {
                throw 1;
            }),
        "Establishment exception fails closed");

    require(
        !exception_case.active(),
        "Exception leaves circuit inactive");
}

} // namespace

int main()
{
    require(
        !valid_native_client_plan(make_plan(2)),
        "Two-hop native route rejected");

    require(
        !valid_native_client_plan(make_plan(5)),
        "Five-hop native route rejected");

    test_plan(3);
    test_plan(4);

    std::cout << "Assertions passed: "
              << passed << '\n';

    return EXIT_SUCCESS;
}
