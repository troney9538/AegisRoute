#include "circuit_state.hpp"

#include <cstdlib>
#include <iostream>
#include <string>

using namespace aegis::relay;

namespace {

unsigned checks = 0;

void check(bool condition, const std::string& message)
{
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        std::exit(1);
    }

    ++checks;
    std::cout << "PASS: " << message << '\n';
}

CircuitState established_circuit(
    aegis::common::CircuitId id)
{
    CircuitState state{};
    state.circuit_id = id;
    state.established = true;
    state.handshake_state =
        HandshakeState::established;

    return state;
}

AuthorizedDownstreamBinding binding(
    aegis::common::CircuitId id,
    std::string relay,
    std::string address,
    CircuitDirection direction =
        CircuitDirection::forward)
{
    AuthorizedDownstreamBinding result{};

    result.relay_id = std::move(relay);
    result.instance_id =
        result.relay_id + "-instance-1";
    result.address = std::move(address);
    result.port = 7000;
    result.circuit_id = id;
    result.inventory_generation = 1;
    result.direction = direction;

    return result;
}

} // namespace

int main()
{
    auto first = established_circuit(41001);
    auto second = established_circuit(41002);
    auto terminal = established_circuit(41003);
    auto returning = established_circuit(41004);

    const auto target1 =
        binding(41001, "B2", "10.250.2.2");

    const auto target2 =
        binding(41002, "D3", "fd00:250:4::3");

    const auto target3 =
        binding(
            41004,
            "C1",
            "fd00:250:3::1",
            CircuitDirection::returning
        );

    check(
        first.native_forwarding_target() == nullptr,
        "No forwarding before extension"
    );

    check(
        !first.commit_authorized_extension(target1),
        "Commit without pending extension rejected"
    );

    check(
        first.begin_extension(),
        "First circuit extension started"
    );

    check(
        first.native_forwarding_target() == nullptr,
        "Pending extension cannot forward"
    );

    check(
        !first.commit_authorized_extension(target2),
        "Cross-circuit binding rejected"
    );

    auto invalid = target1;
    invalid.instance_id.clear();

    check(
        !first.commit_authorized_extension(invalid),
        "Missing downstream instance rejected"
    );

    invalid = target1;
    invalid.address.clear();

    check(
        !first.commit_authorized_extension(invalid),
        "Missing endpoint rejected"
    );

    invalid = target1;
    invalid.port = 0;

    check(
        !first.commit_authorized_extension(invalid),
        "Invalid port rejected"
    );

    invalid = target1;
    invalid.inventory_generation = 0;

    check(
        !first.commit_authorized_extension(invalid),
        "Missing inventory generation rejected"
    );

    invalid = target1;
    invalid.direction =
        static_cast<CircuitDirection>(0);

    check(
        !first.commit_authorized_extension(invalid),
        "Invalid direction rejected"
    );

    check(
        first.commit_authorized_extension(target1),
        "First circuit endpoint committed"
    );

    check(
        first.native_forwarding_target() != nullptr &&
        *first.native_forwarding_target() == target1,
        "First circuit retains IPv4 endpoint"
    );

    check(
        second.begin_extension() &&
        second.commit_authorized_extension(target2),
        "Second circuit endpoint committed"
    );

    check(
        second.native_forwarding_target() != nullptr &&
        *second.native_forwarding_target() == target2,
        "Second circuit retains IPv6 endpoint"
    );

    check(
        first.native_forwarding_target()->relay_id !=
        second.native_forwarding_target()->relay_id,
        "Separate circuits select different downstream relays"
    );

    check(
        *first.native_forwarding_target() == target1,
        "Second allocation does not alter first circuit"
    );

    check(
        !first.begin_extension(),
        "Established downstream cannot be silently replaced"
    );

    auto changed = target1;
    changed.address = "10.250.9.9";

    check(
        !first.commit_authorized_extension(changed),
        "Unauthorized endpoint replacement rejected"
    );

    check(
        *first.native_forwarding_target() == target1,
        "Original session endpoint preserved"
    );

    check(
        terminal.native_forwarding_target() == nullptr,
        "Terminal circuit has no implicit next hop"
    );

    check(
        returning.begin_extension() &&
        returning.commit_authorized_extension(target3),
        "Return-direction binding committed separately"
    );

    check(
        returning.native_forwarding_target() != nullptr &&
        returning.native_forwarding_target()->direction ==
            CircuitDirection::returning,
        "Return direction retained"
    );

    auto unconfirmed = established_circuit(41005);

    check(
        unconfirmed.begin_extension(),
        "Unconfirmed test extension prepared"
    );

    unconfirmed.handshake_state =
        HandshakeState::key_confirmation_pending;

    check(
        !unconfirmed.commit_authorized_extension(
            binding(41005, "A1", "10.250.1.1")
        ),
        "Unconfirmed handshake cannot commit native binding"
    );

    auto legacy = established_circuit(41006);

    check(
        legacy.begin_extension() &&
        legacy.commit_extension({"A1", 41006}),
        "Legacy state remains regression compatible"
    );

    check(
        legacy.native_forwarding_target() == nullptr,
        "Legacy extension cannot become native forwarding target"
    );

    auto replay = established_circuit(41007);

    check(
        replay.consume_authenticated_data_sequence(10),
        "First authenticated data sequence accepted"
    );

    check(
        !replay.consume_authenticated_data_sequence(10),
        "Duplicate data sequence rejected"
    );

    check(
        !replay.consume_authenticated_data_sequence(9),
        "Older data sequence rejected"
    );

    check(
        replay.consume_authenticated_data_sequence(11),
        "New authenticated data sequence accepted"
    );

    check(
        second.consume_authenticated_data_sequence(10),
        "Data replay state isolated per circuit"
    );

    CircuitState inactive{};

    check(
        !inactive.consume_authenticated_data_sequence(1),
        "Inactive circuit cannot consume data sequence"
    );

    CircuitStateTable table;

    check(
        !table.contains(41001),
        "Fresh circuit table contains no stale session"
    );


    // Signed terminal lifecycle validation.
    {
        using namespace aegis::control;

        auto outbound_terminal =
            established_circuit(42001);

        auto return_terminal =
            established_circuit(42002);

        auto intermediate =
            established_circuit(42003);

        SignedNativeTerminalAuthorization outbound_auth{};

        outbound_auth.binding.circuit_id = 42001;
        outbound_auth.binding.direction =
            ExtensionGrantDirection::outbound;

        outbound_auth.binding.boundary =
            NativeBoundary::exit;

        outbound_auth.binding.boundary_id =
            "TEST-EXIT";

        outbound_auth.binding.boundary_instance_id =
            "test-exit-instance";

        outbound_auth.binding.boundary_address =
            "192.0.2.40";

        outbound_auth.binding.boundary_port = 7000;

        auto return_auth = outbound_auth;

        return_auth.binding.circuit_id = 42002;
        return_auth.binding.direction =
            ExtensionGrantDirection::return_path;

        return_auth.binding.boundary =
            NativeBoundary::edge;

        return_auth.binding.boundary_id =
            "TEST-EDGE";

        return_auth.binding.boundary_instance_id =
            "test-edge-instance";

        return_auth.binding.boundary_address =
            "2001:db8::40";

        check(
            !outbound_terminal.is_native_terminal(),
            "New circuit has no implicit terminal role");

        outbound_terminal.native_terminal_authorization =
            outbound_auth;

        return_terminal.native_terminal_authorization =
            return_auth;

        check(
            outbound_terminal.is_native_terminal(),
            "Outbound terminal state retained");

        check(
            return_terminal.is_native_terminal(),
            "Independent return terminal state retained");

        check(
            !intermediate.is_native_terminal(),
            "Terminal role remains circuit-specific");

        check(
            !outbound_terminal.begin_extension(),
            "Outbound terminal cannot begin extension");

        check(
            !return_terminal.begin_extension(),
            "Return terminal cannot begin extension");

        check(
            outbound_terminal.extension_state ==
                ExtensionState::idle &&
            !outbound_terminal.downstream,
            "Rejected extension preserves terminal state");

        check(
            !outbound_terminal.commit_authorized_extension(
                binding(42001, "TEST-RELAY", "192.0.2.60")),
            "Terminal rejects authorized downstream commit");

        check(
            outbound_terminal.native_forwarding_target()
                == nullptr,
            "Outbound terminal has no relay forwarding target");

        check(
            return_terminal.native_forwarding_target()
                == nullptr,
            "Return terminal has no relay forwarding target");

        auto forced_pending =
            established_circuit(42004);

        check(
            forced_pending.begin_extension(),
            "Pending extension test prepared");

        forced_pending.native_terminal_authorization =
            outbound_auth;

        check(
            !forced_pending.commit_extension(
                {"TEST-RELAY", 42004}),
            "Terminal rejects legacy downstream commit");

        check(
            !forced_pending.commit_authorized_extension(
                binding(42004, "TEST-RELAY", "192.0.2.60")),
            "Terminal rejects pending native downstream commit");

        auto forced_downstream =
            established_circuit(42005);

        check(
            forced_downstream.begin_extension() &&
            forced_downstream.commit_authorized_extension(
                binding(42005, "TEST-RELAY", "192.0.2.60")),
            "Established downstream test prepared");

        forced_downstream.native_terminal_authorization =
            outbound_auth;

        check(
            forced_downstream.native_forwarding_target()
                == nullptr,
            "Terminal state suppresses existing relay target");

        check(
            intermediate.begin_extension() &&
            intermediate.commit_authorized_extension(
                binding(42003, "TEST-RELAY", "192.0.2.60")),
            "Independent intermediate circuit remains functional");

        check(
            intermediate.native_forwarding_target()
                != nullptr,
            "Intermediate forwarding remains available");

        check(
            outbound_terminal.native_terminal_authorization
                ->binding.boundary == NativeBoundary::exit &&
            return_terminal.native_terminal_authorization
                ->binding.boundary == NativeBoundary::edge,
            "Forward and return boundary roles remain independent");

        check(
            outbound_terminal.consume_authenticated_data_sequence(1) &&
            return_terminal.consume_authenticated_data_sequence(1),
            "Terminal sequence state isolated by circuit");

        check(
            !outbound_terminal.consume_authenticated_data_sequence(1),
            "Terminal data replay rejected");

        CircuitStateTable terminal_table{};

        check(
            terminal_table.insert(std::move(outbound_terminal)),
            "Outbound terminal inserted");

        check(
            terminal_table.insert(std::move(return_terminal)),
            "Independent return terminal inserted");

        check(
            terminal_table.insert(std::move(intermediate)),
            "Intermediate circuit inserted independently");

        check(
            terminal_table.size() == 3,
            "Three independent circuit states retained");

        check(
            terminal_table.find(42001) &&
            terminal_table.find(42001)->is_native_terminal(),
            "Stored terminal authorization retained");

        check(
            terminal_table.erase(42001),
            "Outbound terminal retired");

        check(
            !terminal_table.contains(42001),
            "Retired outbound terminal unavailable");

        check(
            terminal_table.find(42002) &&
            terminal_table.find(42002)->is_native_terminal(),
            "Outbound retirement preserves return circuit");

        check(
            terminal_table.find(42003) &&
            terminal_table.find(42003)->native_forwarding_target(),
            "Terminal retirement preserves intermediate circuit");

        check(
            terminal_table.erase(42002) &&
            terminal_table.erase(42003) &&
            terminal_table.size() == 0,
            "Circuit table releases retired circuit state");
    }

    std::cout
        << "\nChecks passed: " << checks
        << "\nFailures: 0"
        << "\nNATIVE FORWARDING STATE: PASS\n";

    return 0;
}
