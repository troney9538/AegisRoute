#include "circuit_state.hpp"

#include <cstdlib>
#include <iostream>
#include <string_view>

namespace {

bool expect(
    const bool condition,
    const std::string_view description)
{
    if (!condition) {
        std::cerr
            << "FAIL: "
            << description
            << '\n';

        return false;
    }

    std::cout
        << "PASS: "
        << description
        << '\n';

    return true;
}

} // namespace

int main()
{
    using aegis::relay::CircuitState;
    using aegis::relay::CircuitStateTable;

    bool all_passed{true};

    CircuitStateTable table{};

    all_passed &=
        expect(
            table.size() == 0U,
            "new circuit table is empty"
        );

    CircuitState state{};
    state.circuit_id = 42;
    state.established = true;

    all_passed &=
        expect(
            table.insert(state),
            "circuit 42 inserts successfully"
        );

    all_passed &=
        expect(
            table.contains(42),
            "circuit 42 is present"
        );

    all_passed &=
        expect(
            table.size() == 1U,
            "circuit table contains one entry"
        );

    const CircuitState* found =
        table.find(42);

    all_passed &=
        expect(
            found != nullptr,
            "circuit 42 can be retrieved"
        );

    all_passed &=
        expect(
            found != nullptr &&
            found->established,
            "retrieved circuit preserves state"
        );

    // New circuits must not have an implicit downstream hop.
    all_passed &=
        expect(
            found != nullptr &&
            !found->downstream.has_value(),
            "new circuit has no downstream association"
        );

    // Associate the parent circuit with a downstream relay.
    CircuitState* mutable_state = table.find(42);

    if (mutable_state != nullptr) {
        mutable_state->downstream =
            aegis::relay::DownstreamCircuit{
                "B2",
                84
            };
    }

    const CircuitState* linked = table.find(42);

    all_passed &=
        expect(
            linked != nullptr &&
            linked->downstream.has_value(),
            "downstream association is stored"
        );

    all_passed &=
        expect(
            linked != nullptr &&
            linked->downstream.has_value() &&
            linked->downstream->relay_id == "B2" &&
            linked->downstream->circuit_id == 84,
            "downstream relay and circuit ID are preserved"
        );

    // Removing a downstream association must preserve the parent.
    if (mutable_state != nullptr) {
        mutable_state->downstream.reset();
    }

    const CircuitState* cleared = table.find(42);

    all_passed &=
        expect(
            cleared != nullptr &&
            cleared->established &&
            !cleared->downstream.has_value(),
            "downstream association clears without deleting parent"
        );

    CircuitState duplicate{};
    duplicate.circuit_id = 42;

    all_passed &=
        expect(
            !table.insert(duplicate),
            "duplicate circuit ID is rejected"
        );

    all_passed &=
        expect(
            table.find(999) == nullptr,
            "unknown circuit ID is not found"
        );

    all_passed &=
        expect(
            table.erase(42),
            "circuit 42 can be erased"
        );

    all_passed &=
        expect(
            !table.contains(42),
            "erased circuit is absent"
        );

    all_passed &=
        expect(
            !table.erase(42),
            "erasing missing circuit fails cleanly"
        );

    if (!all_passed) {
        std::cerr
            << "Circuit state tests: FAILED\n";

        return EXIT_FAILURE;
    }

    std::cout
        << "Circuit state tests: PASS\n";

    return EXIT_SUCCESS;
}
