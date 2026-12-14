#include "circuit_state.hpp"

#include <cstdlib>
#include <iostream>
#include <string_view>
#include <utility>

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

    {
        using namespace aegis::relay;
        CircuitState circuit{};

        if (circuit.consume_extension_sequence(7)) {
            std::cerr << "Unestablished circuit accepted an extension sequence\n";
            return 1;
        }

        circuit.established = true;
        if (circuit.consume_extension_sequence(7)) {
            std::cerr << "Circuit without a confirmed hybrid handshake accepted extension\n";
            return 1;
        }

        circuit.handshake_state = HandshakeState::established;
        if (circuit.consume_extension_sequence(0) ||
            !circuit.consume_extension_sequence(7) ||
            !circuit.begin_extension() ||
            !circuit.abort_extension() ||
            circuit.consume_extension_sequence(7) ||
            circuit.consume_extension_sequence(6) ||
            !circuit.consume_extension_sequence(8)) {
            std::cerr << "Extension sequence guard failed\n";
            return 1;
        }
    }

    using aegis::relay::CircuitState;
    using aegis::relay::CircuitStateTable;

    bool all_passed{true};

    // Authenticated hybrid handshake state-machine tests.
    using aegis::relay::HandshakeState;

    CircuitState handshake{};

    all_passed &=
        expect(
            handshake.handshake_state ==
                HandshakeState::created,
            "new handshake starts in created state"
        );

    all_passed &=
        expect(
            !handshake.transition_handshake(
                HandshakeState::established),
            "handshake cannot skip directly to established"
        );

    all_passed &=
        expect(
            handshake.transition_handshake(
                HandshakeState::hybrid_handshake_pending),
            "hybrid handshake can begin"
        );

    all_passed &=
        expect(
            !handshake.transition_handshake(
                HandshakeState::hybrid_handshake_pending),
            "duplicate handshake transition is rejected"
        );

    all_passed &=
        expect(
            handshake.transition_handshake(
                HandshakeState::relay_identity_verified),
            "relay identity verification state is accepted"
        );

    all_passed &=
        expect(
            handshake.transition_handshake(
                HandshakeState::key_confirmation_pending),
            "key confirmation can become pending"
        );

    all_passed &=
        expect(
            handshake.transition_handshake(
                HandshakeState::established),
            "verified handshake reaches established state"
        );

    all_passed &=
        expect(
            handshake.handshake_state ==
                HandshakeState::established,
            "established handshake state is preserved"
        );

    all_passed &=
        expect(
            !handshake.transition_handshake(
                HandshakeState::failed),
            "established handshake cannot revert to failed"
        );

    CircuitState failed_handshake{};

    all_passed &=
        expect(
            failed_handshake.transition_handshake(
                HandshakeState::hybrid_handshake_pending),
            "second handshake can begin"
        );

    all_passed &=
        expect(
            failed_handshake.transition_handshake(
                HandshakeState::failed),
            "pending handshake can fail"
        );

    all_passed &=
        expect(
            !failed_handshake.transition_handshake(
                HandshakeState::established) &&
            !failed_handshake.transition_handshake(
                HandshakeState::hybrid_handshake_pending) &&
            !failed_handshake.transition_handshake(
                HandshakeState::failed),
            "failed handshake cannot recover or repeat failure"
        );

    all_passed &=
        expect(
            failed_handshake.handshake_state ==
                HandshakeState::failed,
            "failed handshake remains failed"
        );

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
            table.insert(std::move(state)),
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

    all_passed &=
        expect(
            found != nullptr &&
            found->extension_state ==
                aegis::relay::ExtensionState::idle,
            "new circuit starts with idle extension state"
        );

    // An extension may be pending without a downstream association.
    CircuitState* pending_state = table.find(42);

    if (pending_state != nullptr) {
        pending_state->extension_state =
            aegis::relay::ExtensionState::pending;
    }

    const CircuitState* pending = table.find(42);

    all_passed &=
        expect(
            pending != nullptr &&
            pending->established &&
            pending->extension_state ==
                aegis::relay::ExtensionState::pending &&
            !pending->downstream.has_value(),
            "pending extension preserves parent circuit"
        );

    if (pending_state != nullptr) {
        pending_state->extension_state =
            aegis::relay::ExtensionState::idle;
    }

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

    // Exercise the controlled extension lifecycle independently.
    CircuitState lifecycle{};
    lifecycle.circuit_id = 100;
    lifecycle.established = true;

    all_passed &=
        expect(
            lifecycle.begin_extension(),
            "extension begins on established idle circuit"
        );

    all_passed &=
        expect(
            !lifecycle.begin_extension(),
            "duplicate pending extension is rejected"
        );

    all_passed &=
        expect(
            !lifecycle.commit_extension({"", 200}),
            "empty downstream relay ID is rejected"
        );

    all_passed &=
        expect(
            !lifecycle.commit_extension({"B2", 0}),
            "zero downstream circuit ID is rejected"
        );

    all_passed &=
        expect(
            lifecycle.extension_state ==
                aegis::relay::ExtensionState::pending &&
            !lifecycle.downstream.has_value(),
            "invalid commit preserves pending state"
        );

    all_passed &=
        expect(
            lifecycle.abort_extension(),
            "pending extension can be aborted"
        );

    all_passed &=
        expect(
            lifecycle.established &&
            lifecycle.extension_state ==
                aegis::relay::ExtensionState::idle &&
            !lifecycle.downstream.has_value(),
            "aborted extension preserves established parent"
        );

    all_passed &=
        expect(
            !lifecycle.abort_extension(),
            "abort without pending extension is rejected"
        );

    all_passed &=
        expect(
            lifecycle.begin_extension(),
            "extension can restart after abort"
        );

    all_passed &=
        expect(
            lifecycle.commit_extension({"B2", 200}),
            "valid downstream extension commits"
        );

    all_passed &=
        expect(
            lifecycle.extension_state ==
                aegis::relay::ExtensionState::established &&
            lifecycle.downstream.has_value() &&
            lifecycle.downstream->relay_id == "B2" &&
            lifecycle.downstream->circuit_id == 200,
            "committed extension preserves downstream metadata"
        );

    all_passed &=
        expect(
            !lifecycle.begin_extension() &&
            !lifecycle.commit_extension({"B3", 300}) &&
            !lifecycle.abort_extension(),
            "established downstream cannot be overwritten"
        );

    CircuitState inactive{};
    inactive.circuit_id = 101;

    all_passed &=
        expect(
            !inactive.begin_extension(),
            "unestablished parent cannot begin extension"
        );

    CircuitState duplicate{};
    duplicate.circuit_id = 42;

    all_passed &=
        expect(
            !table.insert(std::move(duplicate)),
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
