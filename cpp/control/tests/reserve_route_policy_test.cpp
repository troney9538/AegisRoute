#include <aegis/control/reserve_route_policy.hpp>

#include <cassert>
#include <chrono>
#include <initializer_list>
#include <iostream>

namespace {

using namespace aegis::control;
using namespace std::chrono_literals;

constexpr std::uint64_t generation = 17;
constexpr std::uint64_t now_unix = 1'796'886'100;
constexpr ReserveAuthorizationWindow authorized{generation, now_unix - 10, now_unix + 40};
const auto now = std::chrono::steady_clock::time_point{120s};

RouteEvaluationService topology(
    std::initializer_list<std::string_view> healthy,
    std::string_view quarantined = {}, std::string_view stale = {})
{
    RelayInventorySnapshot inventory{generation, {}};
    for (const char domain : {'A', 'B', 'C', 'D', 'E', 'F'}) {
        const std::string id(1, domain);
        inventory.relays.push_back({
            id, static_cast<RelayDomain>(domain), "10.51.0.10", {},
            id == quarantined ? RelayAdministrativeState::quarantined
                              : RelayAdministrativeState::enabled,
            "instance-" + id});
    }
    inventory.relays.push_back({"B2", RelayDomain::B, "10.51.0.11", {},
                                RelayAdministrativeState::enabled, "instance-B2"});
    RouteEvaluationService evaluation;
    assert(evaluation.apply_inventory(inventory, true) == InventoryApplyResult::applied);
    for (const auto id : healthy) {
        assert(evaluation.update_health({
            std::string(id), RelayHealthStatus::healthy,
            id == stale ? now - 31s : now, 1ms, 0, "instance-" + std::string(id)}));
    }
    return evaluation;
}

std::optional<ReserveRouteApproval> decide(
    const RouteEvaluationService& evaluation, const RouteCandidate& route,
    ReserveAuthorizationWindow window = authorized,
    std::uint64_t request_generation = generation)
{
    return evaluate_reserve_route(evaluation, route, request_generation, window,
                                  now_unix, now, 30s);
}

} // namespace

int main()
{
    const auto parsed = parse_reserve_authorization(
        "version=1\ninventory_generation=17\nissued_at=100\nexpires_at=400\n");
    assert(parsed && parsed->inventory_generation == 17 && parsed->expires_at == 400);
    for (const auto invalid : {
        "version=2\ninventory_generation=17\nissued_at=100\nexpires_at=400\n",
        "version=1\ninventory_generation=0\nissued_at=100\nexpires_at=400\n",
        "version=1\ninventory_generation=17\nissued_at=100\nexpires_at=401\n",
        "version=1\ninventory_generation=17\nissued_at=100\nexpires_at=100\n",
        "version=1\ninventory_generation=17\nissued_at=100\nexpires_at=99\n",
        "version=1\ninventory_generation=17\nissued_at=100\nexpires_at=400",
        "version=1\ninventory_generation=17\nissued_at=100\nexpires_at=400\nexpires_at=401\n",
        "version=1\ninventory_generation=17\nissued_at=-100\nexpires_at=400\n",
        "version=1\ninventory_generation=18446744073709551616\nissued_at=100\nexpires_at=400\n"
    }) {
        assert(!parse_reserve_authorization(invalid));
    }

    const RouteCandidate use_e{{"A", "B", "E"}};
    const RouteCandidate use_e_and_f{{"A", "E", "F"}};
    const auto shortage = topology({"A", "B", "B2", "E", "F"});
    auto approval = decide(shortage, use_e);
    assert(approval && approval->inventory_generation == generation);
    assert(approval->expires_at == authorized.expires_at);
    assert(!shortage.evaluate(use_e, now, 30s).approved());
    assert(!decide(shortage, use_e_and_f));
    assert(!decide(shortage, {{"A", "B", "B2", "E"}}));
    assert(!decide(shortage, {{"A", "B", "not-enrolled"}}));
    assert(!decide(topology({"A", "B", "C", "E", "F"}), use_e));
    assert(!decide(topology({"A", "B", "E"}, "E"), use_e));
    assert(!decide(topology({"A", "B", "E"}, {}, "E"), use_e));
    assert(decide(topology({"A", "E", "F"}), use_e_and_f));

    assert(!decide(shortage, use_e, {}));
    assert(!decide(shortage, use_e, authorized, generation - 1));
    assert(!decide(shortage, use_e, {generation + 1, now_unix - 5, now_unix + 20}));
    assert(!decide(shortage, use_e, {generation, now_unix - 30, now_unix}));
    assert(!decide(shortage, use_e, {generation, now_unix + 1, now_unix + 20}));
    assert(!decide(shortage, use_e, {generation, now_unix - 1, now_unix + 300}));
    auto mismatched = topology({"A", "B", "E"}, {}, "E");
    assert(!mismatched.update_health({"E", RelayHealthStatus::healthy, now, 1ms, 0, "wrong-instance"}));
    assert(!decide(mismatched, use_e));

    const auto reply = encode_reserve_route_reply(ReserveRouteApproval{0x0102030405060708, 0x1112131415161718});
    assert(reply[5] == 0 && reply[8] == 0x01 && reply[15] == 0x08 &&
           reply[16] == 0x11 && reply[23] == 0x18);
    const auto denied = encode_reserve_route_reply(std::nullopt);
    assert(denied[5] == 1 && std::all_of(denied.begin() + 8, denied.end(),
                                         [](auto byte) { return byte == 0; }));
    std::cout << "reserve-route policy regression passed\n";
}
