#include <aegis/control/native_grant_issuer.hpp>

#include <chrono>
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

using namespace aegis::control;
using namespace aegis::crypto;

namespace {

unsigned passed = 0;
unsigned failed = 0;

void check(bool condition, const std::string& description)
{
    if (condition) {
        ++passed;
        std::cout << "PASS: " << description << '\n';
    } else {
        ++failed;
        std::cerr << "FAIL: " << description << '\n';
    }
}

}

int main()
{
    using namespace std::chrono;

    Ed25519KeyPair ed{};
    MlDsa65KeyPair pq{};

    if (!ed25519_generate_key_pair(ed) ||
        !ml_dsa_65_generate_key_pair(pq)) {
        std::cerr << "FAIL: Hybrid key generation\n";
        return EXIT_FAILURE;
    }

    check(true, "Ephemeral hybrid issuer keys generated");

    RouteEvaluationService policy{};
    RelayInventorySnapshot inventory{};

    inventory.generation = 1;

    const RelayDomain domains[] = {
        RelayDomain::A,
        RelayDomain::B,
        RelayDomain::C,
        RelayDomain::D
    };

    for (unsigned d = 0; d < 4; ++d) {
        for (unsigned n = 1; n <= 3; ++n) {
            RelayRecord relay{};

            relay.relay_id =
                std::string(1, static_cast<char>('A' + d)) +
                std::to_string(n);

            relay.domain = domains[d];

            relay.ipv4_address =
                "10.250." + std::to_string(d + 1) +
                "." + std::to_string(n + 10);

            relay.ipv6_address =
                "fd00:" + std::to_string(d + 1) +
                "::" + std::to_string(n + 10);

            relay.instance_id = relay.relay_id + "-instance-1";
            relay.state = RelayAdministrativeState::enabled;

            inventory.relays.push_back(relay);
        }
    }

    if (policy.apply_inventory(inventory, true) !=
        InventoryApplyResult::applied) {
        std::cerr << "FAIL: Fixture inventory\n";
        return EXIT_FAILURE;
    }

    const auto now = steady_clock::now();

    for (const auto& relay : inventory.relays) {
        RelayHealthObservation health{};

        health.relay_id = relay.relay_id;
        health.instance_id = relay.instance_id;
        health.status = RelayHealthStatus::healthy;
        health.observed_at = now;

        if (!policy.update_health(health)) {
            std::cerr << "FAIL: Fixture health\n";
            return EXIT_FAILURE;
        }
    }

    AdaptiveRouteAllocator allocator{};

    const auto forward = allocator.select(
        policy, now, seconds{30}, 3, {});

    if (!forward) {
        std::cerr << "FAIL: Forward allocation\n";
        return EXIT_FAILURE;
    }

    const auto returning = allocator.select(
        policy, now, seconds{30}, 3, {forward->route});

    if (!returning) {
        std::cerr << "FAIL: Return allocation\n";
        return EXIT_FAILURE;
    }

    check(
        forward->route.relay_ids != returning->route.relay_ids,
        "Forward and return allocations differ");

    for (unsigned direction_index = 0;
         direction_index < 2;
         ++direction_index) {

        const auto& allocation =
            direction_index == 0 ? *forward : *returning;

        const auto direction =
            direction_index == 0
                ? ExtensionGrantDirection::outbound
                : ExtensionGrantDirection::return_path;

        const std::uint64_t circuit_id =
            41001 + direction_index;

        std::cout << "Allocated circuit " << circuit_id << ':';

        for (const auto& relay : allocation.route.relay_ids) {
            std::cout << ' ' << relay;
        }

        std::cout << '\n';

        for (std::size_t hop = 0; hop < 2; ++hop) {
            for (const bool ipv6 : {false, true}) {

                const auto expected =
                    derive_native_extension_binding(
                        policy, allocation, hop,
                        circuit_id, direction,
                        "native-test-issuer",
                        ipv6, now, seconds{30});

                if (!expected) {
                    std::cerr << "FAIL: Expected binding\n";
                    return EXIT_FAILURE;
                }

                SignedExtensionGrantV1 token{};

                if (!issue_native_extension_grant(
                        policy, allocation, hop,
                        circuit_id, direction,
                        "native-test-issuer",
                        ipv6,
                        ed.private_key,
                        pq.private_key,
                        token)) {
                    std::cerr << "FAIL: Grant issuance\n";
                    return EXIT_FAILURE;
                }

                NativeGrantAuthorizationContext context{};

                context.expected_binding = *expected;
                context.pinned_issuer_keys.ed25519 =
                    ed.public_key;
                context.pinned_issuer_keys.ml_dsa_65 =
                    pq.public_key;
                context.authenticated_allocation = true;

                const auto unix_now =
                    static_cast<std::uint64_t>(
                        duration_cast<seconds>(
                            system_clock::now()
                                .time_since_epoch()).count());

                check(
                    authorize_native_extension(
                        token, context, unix_now),
                    "Valid hybrid-signed dynamic grant accepted");

                check(
                    token.grant.next_relay_id ==
                        allocation.route.relay_ids[hop + 1],
                    "Grant follows selected route");

                std::vector<std::uint8_t> wire{};
                SignedExtensionGrantV1 decoded{};

                check(
                    encode_signed_extension_grant_v1(token, wire) &&
                    decode_signed_extension_grant_v1(wire, decoded) &&
                    authorize_native_extension(
                        decoded, context, unix_now),
                    "Signed grant wire round trip");


                // Exercise the mapped grant independently of the
                // existing compatibility grant.
                const std::uint64_t downstream_id =
                    circuit_id ^ 0x8000000000000000ULL;

                const auto mapped_expected =
                    derive_native_extension_binding(
                        policy, allocation, hop,
                        circuit_id, direction,
                        "native-test-issuer",
                        ipv6, now, seconds{30},
                        downstream_id);

                if (!mapped_expected) {
                    std::cerr << "FAIL: Mapped binding derivation\n";
                    return EXIT_FAILURE;
                }

                SignedExtensionGrantV1 mapped{};

                if (!issue_native_extension_grant(
                        policy, allocation, hop,
                        circuit_id, direction,
                        "native-test-issuer",
                        ipv6,
                        ed.private_key,
                        pq.private_key,
                        mapped,
                        downstream_id)) {
                    std::cerr << "FAIL: Mapped grant issuance\n";
                    return EXIT_FAILURE;
                }

                auto mapped_context = context;
                mapped_context.expected_binding =
                    *mapped_expected;

                check(
                    mapped.grant.circuit_id == circuit_id &&
                    mapped.grant.next_circuit_id == downstream_id &&
                    mapped.grant.downstream_circuit_id() ==
                        downstream_id,
                    "Distinct signed hop-local IDs retained");

                check(
                    authorize_native_extension(
                        mapped, mapped_context, unix_now),
                    "Genuine hybrid-signed mapped grant accepted");

                std::vector<std::uint8_t> mapped_wire{};
                SignedExtensionGrantV1 mapped_decoded{};

                check(
                    encode_signed_extension_grant_v1(
                        mapped, mapped_wire) &&
                    decode_signed_extension_grant_v1(
                        mapped_wire, mapped_decoded) &&
                    mapped_decoded.grant.next_circuit_id ==
                        downstream_id &&
                    authorize_native_extension(
                        mapped_decoded,
                        mapped_context,
                        unix_now),
                    "Mapped grant wire round trip");

                auto changed_mapping = mapped;
                changed_mapping.grant.next_circuit_id ^= 1U;

                check(
                    !authorize_native_extension(
                        changed_mapping,
                        mapped_context,
                        unix_now),
                    "Modified downstream ID rejected");

                changed_mapping = mapped;
                changed_mapping.grant.next_circuit_id = 0;

                check(
                    !authorize_native_extension(
                        changed_mapping,
                        mapped_context,
                        unix_now),
                    "Unsigned mapped-to-legacy downgrade rejected");

                changed_mapping = mapped;
                changed_mapping.grant.next_circuit_id =
                    circuit_id;

                check(
                    !authorize_native_extension(
                        changed_mapping,
                        mapped_context,
                        unix_now),
                    "Identical incoming and downstream IDs rejected");

                auto wrong_mapping_context = mapped_context;
                wrong_mapping_context.expected_binding
                    .next_circuit_id ^= 1U;

                check(
                    !authorize_native_extension(
                        mapped,
                        wrong_mapping_context,
                        unix_now),
                    "Valid signature cannot override allocated mapping");

                check(
                    !authorize_native_extension(
                        token,
                        mapped_context,
                        unix_now),
                    "Genuine legacy grant rejected for mapped allocation");

                check(
                    !authorize_native_extension(
                        mapped,
                        context,
                        unix_now),
                    "Mapped grant rejected for legacy allocation");

                check(
                    !derive_native_extension_binding(
                        policy, allocation, hop,
                        circuit_id, direction,
                        "native-test-issuer",
                        ipv6, now, seconds{30},
                        circuit_id),
                    "Controller rejects identical hop-local IDs");

                auto altered = token;

                altered.signature.ed25519[0] ^= 1U;

                check(
                    !authorize_native_extension(
                        altered, context, unix_now),
                    "Modified Ed25519 signature rejected");

                altered = token;
                altered.signature.ml_dsa_65[0] ^= 1U;

                check(
                    !authorize_native_extension(
                        altered, context, unix_now),
                    "Modified ML-DSA signature rejected");

                altered = token;
                altered.grant.next_port = 7001;

                check(
                    !authorize_native_extension(
                        altered, context, unix_now),
                    "Modified endpoint rejected");

                auto wrong_context = context;
                ++wrong_context.expected_binding.circuit_id;

                check(
                    !authorize_native_extension(
                        token, wrong_context, unix_now),
                    "Cross-circuit grant rejected");

                wrong_context = context;

                wrong_context.expected_binding.direction =
                    direction == ExtensionGrantDirection::outbound
                        ? ExtensionGrantDirection::return_path
                        : ExtensionGrantDirection::outbound;

                check(
                    !authorize_native_extension(
                        token, wrong_context, unix_now),
                    "Cross-direction grant rejected");

                wrong_context = context;

                ++wrong_context.expected_binding.inventory_generation;

                check(
                    !authorize_native_extension(
                        token, wrong_context, unix_now),
                    "Wrong inventory generation rejected");

                wrong_context = context;

                wrong_context.expected_binding.relay_instance_id =
                    "replacement-instance";

                check(
                    !authorize_native_extension(
                        token, wrong_context, unix_now),
                    "Wrong local relay instance rejected");

                wrong_context = context;

                wrong_context.expected_binding.next_relay_instance_id =
                    "replacement-downstream-instance";

                check(
                    !authorize_native_extension(
                        token, wrong_context, unix_now),
                    "Wrong downstream instance rejected");

                check(
                    !authorize_native_extension(
                        token, context,
                        token.grant.expires_at_unix_seconds),
                    "Expired signed grant rejected");
            }
        }
    }

    check(
        !derive_native_extension_binding(
            policy, *forward, 2, 41001,
            ExtensionGrantDirection::outbound,
            "native-test-issuer",
            false, now, seconds{30}),
        "Terminal hop cannot issue relay extension");

    check(
        !derive_native_extension_binding(
            policy, *forward, 0, 41001,
            ExtensionGrantDirection::outbound,
            "native-test-issuer",
            false, now + seconds{31}, seconds{30}),
        "Stale health prevents new extension authorization");

    inventory.generation = 2;

    check(
        policy.apply_inventory(inventory, true) ==
            InventoryApplyResult::applied,
        "New inventory generation accepted");

    check(
        !derive_native_extension_binding(
            policy, *forward, 0, 41001,
            ExtensionGrantDirection::outbound,
            "native-test-issuer",
            false, now, seconds{30}),
        "Stale allocation cannot issue new grant");

    std::cout << "Checks passed: " << passed << '\n';
    std::cout << "Failures: " << failed << '\n';

    return failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
