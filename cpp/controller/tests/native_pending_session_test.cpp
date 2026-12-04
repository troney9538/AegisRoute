#include <aegis/control/controller_circuit_lifecycle.hpp>
#include <iostream>

int main() {
    using namespace aegis::control;
    ControllerCircuitLifecycle lifecycle;
    const auto direction = CircuitDirection::forward;
    if (!lifecycle.create("expired-pending", direction) ||
        !lifecycle.discard_unallocated_pending("expired-pending", direction) ||
        lifecycle.find("expired-pending", direction) != nullptr ||
        lifecycle.discard_unallocated_pending("expired-pending", direction)) return 1;
    if (!lifecycle.create("directional", direction) ||
        !lifecycle.create("directional", CircuitDirection::return_path) ||
        !lifecycle.discard_unallocated_pending("directional", direction) ||
        lifecycle.find("directional", CircuitDirection::return_path) == nullptr) return 4;
    std::cout << "UNALLOCATED PENDING SESSION CLEANUP PASS\n";
    return 0;
}
