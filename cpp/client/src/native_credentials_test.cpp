#include "native_credential_admission.hpp"
#include "native_credential_ipc_test.hpp"

#include <cstdlib>
#include <iostream>

namespace {
unsigned passed{}, failed{};

void check(bool ok, const char* description)
{
    if (ok) {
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
    using namespace aegis;
    using namespace aegis::control;

    crypto::Ed25519KeyPair allocation_ed{}, grant_ed{}, peer_ed{};
    crypto::MlDsa65KeyPair allocation_pq{}, grant_pq{}, peer_pq{};

    if (!crypto::ed25519_generate_key_pair(allocation_ed) ||
        !crypto::ml_dsa_65_generate_key_pair(allocation_pq) ||
        !crypto::ed25519_generate_key_pair(grant_ed) ||
        !crypto::ml_dsa_65_generate_key_pair(grant_pq) ||
        !crypto::ed25519_generate_key_pair(peer_ed) ||
        !crypto::ml_dsa_65_generate_key_pair(peer_pq)) {
        std::cerr << "Hybrid test key generation failed\n";
        return EXIT_FAILURE;
    }

    const crypto::HybridPublicKeys peer_keys{
        peer_ed.public_key, peer_pq.public_key
    };
    const std::vector<std::uint8_t> request{0x41, 0x47, 0x48, 2, 1};

    // These are signed component fixtures, not live hybrid handshakes.
    for (std::size_t count : {std::size_t{3}, std::size_t{4}}) {
        for (auto direction : {
                ExtensionGrantDirection::outbound,
                ExtensionGrantDirection::return_path}) {
            for (bool ipv6 : {false, true}) {
                const auto now = native_credential_time();
                std::vector<NativeRelayTrustContext> trust(count);
                for (std::size_t i = 0; i < count; ++i) {
                    auto& item = trust[i];
                    item.issuer_key_id = "fixture-issuer";
                    item.relay_id = "R" + std::to_string(i + 1);
                    item.relay_instance_id =
                        item.relay_id + "-instance";
                    item.inventory_generation = 7;
                    item.allocation_issuer_keys = {
                        allocation_ed.public_key, allocation_pq.public_key
                    };
                    item.grant_issuer_keys = {
                        grant_ed.public_key, grant_pq.public_key
                    };
                }

                NativeTerminalTrustContext terminal_trust{};
                terminal_trust.relay = trust.back();
                terminal_trust.boundary =
                    direction == ExtensionGrantDirection::outbound
                        ? NativeBoundary::exit : NativeBoundary::edge;
                terminal_trust.boundary_id =
                    terminal_trust.boundary == NativeBoundary::exit
                        ? "FIXTURE-EXIT" : "FIXTURE-EDGE";
                terminal_trust.boundary_instance_id = "boundary-instance";
                terminal_trust.boundary_address =
                    ipv6 ? "2001:db8::10" : "192.0.2.10";
                terminal_trust.boundary_port = 7000;

                NativeCredentialSet set{};
                set.session_id = "fixture-session";
                set.initiator_id = "fixture-initiator";
                set.initiator_keys = peer_keys;
                set.direction = direction;
                set.inventory_generation = 7;
                set.expires_at = now + 10;

                for (std::size_t i = 0; i + 1 < count; ++i) {
                    NativeIntermediateCredential hop{};
                    ExtensionGrantV1 binding{};
                    binding.issuer_key_id = trust[i].issuer_key_id;
                    binding.circuit_id = 8000 + i;
                    binding.next_circuit_id = 8001 + i;
                    binding.direction = direction;
                    binding.inventory_generation = 7;
                    binding.relay_id = trust[i].relay_id;
                    binding.relay_instance_id =
                        trust[i].relay_instance_id;
                    binding.next_relay_id = trust[i + 1].relay_id;
                    binding.next_relay_instance_id =
                        trust[i + 1].relay_instance_id;
                    binding.next_address =
                        ipv6 ? "2001:db8::20" : "192.0.2.20";
                    binding.next_port = 7000;
                    binding.expires_at_unix_seconds = now + 50;

                    if (!sign_native_allocation_context(
                            binding, allocation_ed.private_key,
                            allocation_pq.private_key, hop.allocation)) {
                        return EXIT_FAILURE;
                    }
                    hop.ownership.allocation = binding;
                    hop.ownership.initiator_id = set.initiator_id;
                    hop.ownership.initiator_keys = peer_keys;
                    if (!sign_native_initiator_binding(
                            hop.ownership, allocation_ed.private_key,
                            allocation_pq.private_key)) {
                        return EXIT_FAILURE;
                    }
                    hop.grant.grant = binding;
                    hop.grant.grant.expires_at_unix_seconds = now + 10;
                    if (!sign_extension_grant_v1(
                            hop.grant.grant, grant_ed.private_key,
                            grant_pq.private_key, hop.grant.signature)) {
                        return EXIT_FAILURE;
                    }
                    set.intermediates.push_back(std::move(hop));
                }

                NativeTerminalBinding terminal{};
                terminal.issuer_key_id = trust.back().issuer_key_id;
                terminal.circuit_id = 8000 + count - 1;
                terminal.direction = direction;
                terminal.inventory_generation = 7;
                terminal.relay_id = trust.back().relay_id;
                terminal.relay_instance_id = trust.back().relay_instance_id;
                terminal.boundary = terminal_trust.boundary;
                terminal.boundary_id = terminal_trust.boundary_id;
                terminal.boundary_instance_id =
                    terminal_trust.boundary_instance_id;
                terminal.boundary_address =
                    terminal_trust.boundary_address;
                terminal.boundary_port = terminal_trust.boundary_port;
                terminal.expires_at_unix_seconds = now + 50;

                if (!sign_native_terminal_authorization(
                        terminal, allocation_ed.private_key,
                        allocation_pq.private_key, set.terminal)) {
                    return EXIT_FAILURE;
                }
                set.terminal_ownership.terminal = terminal;
                set.terminal_ownership.initiator_id = set.initiator_id;
                set.terminal_ownership.initiator_keys = peer_keys;
                if (!sign_native_terminal_initiator_binding(
                        set.terminal_ownership, allocation_ed.private_key,
                        allocation_pq.private_key) ||
                    !sign_native_credential_set(
                        set, allocation_ed.private_key,
                        allocation_pq.private_key)) {
                    return EXIT_FAILURE;
                }

                const auto verify = [&](const auto& candidate) {
                    return verify_native_credential_set(
                        candidate, "fixture-session", "fixture-initiator",
                        peer_keys, direction, trust, terminal_trust, now);
                };
                check(verify(set), "Signed three/four-hop credential set");

                client::credential_fixture::exercise_ipc(
                    set, trust,
                    [&](const crypto::HybridPublicKeys& worker_keys,
                        const std::array<std::uint8_t, 32>& nonce,
                        NativeCredentialSet& output) {
                        auto candidate = set;
                        candidate.initiator_keys = worker_keys;
                        candidate.delivery_nonce = nonce;
                        for (auto& item : candidate.intermediates) {
                            item.ownership.initiator_keys = worker_keys;
                            if (!sign_native_initiator_binding(
                                    item.ownership,
                                    allocation_ed.private_key,
                                    allocation_pq.private_key))
                                return false;
                        }
                        candidate.terminal_ownership.initiator_keys =
                            worker_keys;
                        if (!sign_native_terminal_initiator_binding(
                                candidate.terminal_ownership,
                                allocation_ed.private_key,
                                allocation_pq.private_key) ||
                            !sign_native_credential_set(
                                candidate, allocation_ed.private_key,
                                allocation_pq.private_key) ||
                            !verify_native_credential_set(
                                candidate, set.session_id, set.initiator_id,
                                worker_keys, direction, trust,
                                terminal_trust, native_credential_time()))
                            return false;
                        output = std::move(candidate);
                        return true;
                    }, check);

                const auto reject = [&](auto mutate, const char* label) {
                    auto altered = set;
                    mutate(altered);
                    check(!verify(altered), label);
                };

                reject([](auto& s) { s.session_id += "-other"; },
                       "Session relabeling denied");
                reject([](auto& s) { s.initiator_id += "-other"; },
                       "Initiator substitution denied");
                reject([](auto& s) { ++s.inventory_generation; },
                       "Generation substitution denied");
                reject([](auto& s) { ++s.expires_at; },
                       "Envelope expiry substitution denied");
                reject([](auto& s) { s.signature.ed25519[0] ^= 1; },
                       "Envelope Ed25519 tampering denied");
                reject([](auto& s) { s.signature.ml_dsa_65[0] ^= 1; },
                       "Envelope ML-DSA tampering denied");
                reject([](auto& s) {
                    ++s.intermediates[0]
                        .allocation.expected_binding.next_circuit_id;
                }, "Hop mapping substitution denied");
                reject([](auto& s) {
                    s.intermediates[0].grant.signature.ed25519[0] ^= 1;
                }, "Grant Ed25519 tampering denied");
                reject([](auto& s) {
                    s.intermediates[0].grant.signature.ml_dsa_65[0] ^= 1;
                }, "Grant ML-DSA tampering denied");
                reject([](auto& s) {
                    s.intermediates[0].ownership.signature.ed25519[0] ^= 1;
                }, "Ownership Ed25519 tampering denied");
                reject([](auto& s) {
                    s.intermediates[0].ownership.signature.ml_dsa_65[0] ^= 1;
                }, "Ownership ML-DSA tampering denied");
                reject([](auto& s) {
                    s.intermediates[0].allocation.signature.ed25519[0] ^= 1;
                }, "Allocation Ed25519 tampering denied");
                reject([](auto& s) {
                    s.intermediates[0].allocation.signature.ml_dsa_65[0] ^= 1;
                }, "Allocation ML-DSA tampering denied");
                reject([](auto& s) {
                    s.terminal.signature.ed25519[0] ^= 1;
                }, "Terminal Ed25519 tampering denied");
                reject([](auto& s) {
                    s.terminal.signature.ml_dsa_65[0] ^= 1;
                }, "Terminal ML-DSA tampering denied");
                reject([](auto& s) {
                    s.terminal_ownership.signature.ed25519[0] ^= 1;
                }, "Terminal owner Ed25519 tampering denied");
                reject([](auto& s) {
                    s.terminal_ownership.signature.ml_dsa_65[0] ^= 1;
                }, "Terminal owner ML-DSA tampering denied");
                reject([](auto& s) {
                    s.terminal.binding.boundary_address = "192.0.2.99";
                }, "Boundary address substitution denied");
                reject([](auto& s) {
                    std::swap(s.intermediates[0], s.intermediates[1]);
                }, "Route reordering denied");
                reject([](auto& s) {
                    s.terminal.binding.circuit_id =
                        s.intermediates[0].allocation
                            .expected_binding.circuit_id;
                }, "Repeated hop-local circuit ID denied");

                auto wrong_trust = trust;
                wrong_trust[0].relay_instance_id += "-replaced";
                check(!verify_native_credential_set(
                    set, set.session_id, set.initiator_id, peer_keys,
                    direction, wrong_trust, terminal_trust, now),
                    "Replaced relay instance denied");

                wrong_trust = trust;
                wrong_trust[0].allocation_issuer_keys.ed25519 =
                    peer_ed.public_key;
                check(!verify_native_credential_set(
                    set, set.session_id, set.initiator_id, peer_keys,
                    direction, wrong_trust, terminal_trust, now),
                    "Initiator cannot replace Controller Trust");

                check(!verify_native_credential_set(
                    set, "another-session", set.initiator_id, peer_keys,
                    direction, trust, terminal_trust, now),
                    "Expected session ownership enforced");

                check(!verify_native_credential_set(
                    set, set.session_id, set.initiator_id, peer_keys,
                    direction, trust, terminal_trust, set.expires_at),
                    "Expired credential set denied");

                const auto opposite =
                    direction == ExtensionGrantDirection::outbound
                        ? ExtensionGrantDirection::return_path
                        : ExtensionGrantDirection::outbound;
                check(!verify_native_credential_set(
                    set, set.session_id, set.initiator_id, peer_keys,
                    opposite, trust, terminal_trust, now),
                    "Direction substitution denied");

                std::vector<client::NativeClientHopPlan> plan{};
                check(client::build_native_credential_plan(
                    set, set.session_id, set.initiator_id, peer_keys,
                    direction, trust, terminal_trust, now, plan) &&
                    plan.size() == count &&
                    client::valid_native_client_plan(plan),
                    "Verified credentials produce mapped client plan");

                for (std::size_t i = 0; i < count; ++i) {
                    std::vector<std::uint8_t> wire{};
                    const bool encoded =
                        client::build_native_credential_admission(
                            set, set.session_id, set.initiator_id,
                            peer_keys, direction, trust, terminal_trust,
                            i, request, peer_ed.private_key,
                            peer_pq.private_key, now, wire);
                    check(encoded, "Client admission encoded");

                    std::vector<std::uint8_t> verified_inner{};
                    std::array<std::uint8_t, 32> verified_reference{};
                    const auto expected_id = i + 1 == count
                        ? terminal.circuit_id
                        : set.intermediates[i]
                              .allocation.expected_binding.circuit_id;
                    check(encoded && verify_native_session_admission(
                        wire, trust[i], expected_id, now,
                        verified_inner, verified_reference),
                        "Receiver authenticates hop-local session certificate");

                    check(verified_reference ==
                              set.session_certificates[i].reference,
                          "Receiver obtains only its assigned session reference");

                    auto altered_session = wire;
                    if (altered_session.size() >
                            9 + native_session_certificate_size) {
                        altered_session[14] ^= 1;
                    }
                    std::vector<std::uint8_t> rejected_inner{7};
                    std::array<std::uint8_t, 32> rejected_reference{};
                    check(!verify_native_session_admission(
                        altered_session, trust[i], expected_id, now,
                        rejected_inner, rejected_reference) &&
                        rejected_inner == std::vector<std::uint8_t>{7},
                        "Altered session reference rejected without output mutation");

                    altered_session = wire;
                    if (altered_session.size() >
                            9 + native_session_certificate_size)
                        altered_session[
                            9 + native_session_certificate_size - 1] ^= 1;
                    check(!verify_native_session_admission(
                        altered_session, trust[i], expected_id, now,
                        rejected_inner, rejected_reference),
                        "Altered session issuer signature rejected");

                    check(!verify_native_session_admission(
                        wire, trust[i], expected_id + 1, now,
                        rejected_inner, rejected_reference),
                        "Session certificate cannot cross hop-local IDs");

                    check(!verify_native_session_admission(
                        wire, trust[i], expected_id,
                        set.session_certificates[i].expires_at,
                        rejected_inner, rejected_reference),
                        "Expired hop session certificate rejected");

                    check(!verify_native_session_admission(
                        verified_inner, trust[i], expected_id, now,
                        rejected_inner, rejected_reference),
                        "Raw admission cannot bypass session envelope");

                    auto wrong_session_trust = trust[i];
                    wrong_session_trust.relay_instance_id += "-replacement";
                    check(!verify_native_session_admission(
                        wire, wrong_session_trust, expected_id, now,
                        rejected_inner, rejected_reference),
                        "Session certificate rejects replaced relay instance");

                    if (i + 1 == count) {
                        NativeTerminalAdmission admitted{};
                        check(encoded &&
                            verify_native_terminal_admission(
                                verified_inner, terminal_trust,
                                terminal.circuit_id, direction,
                                set.initiator_id, peer_keys, now, admitted),
                            "Terminal receiver verifies client admission");

                        if (!wire.empty())
                            wire.back() ^= 1;
                        std::vector<std::uint8_t> altered_inner{};
                        std::array<std::uint8_t, 32> altered_reference{};
                        const bool altered_accepted =
                            verify_native_session_admission(
                                wire, trust[i], expected_id, now,
                                altered_inner, altered_reference) &&
                            verify_native_terminal_admission(
                                altered_inner, terminal_trust,
                                terminal.circuit_id, direction,
                                set.initiator_id, peer_keys, now, admitted);
                        check(!altered_accepted,
                              "Altered terminal possession proof denied");
                    }
                }

                const std::vector<std::uint8_t> sentinel{9, 8, 7};
                auto output = sentinel;
                check(!client::build_native_credential_admission(
                    set, set.session_id, set.initiator_id,
                    peer_keys, direction, trust, terminal_trust,
                    count - 1, request,
                    grant_ed.private_key, grant_pq.private_key,
                    now, output) && output == sentinel,
                    "Wrong initiator signing keys preserve output");

                check(!client::build_native_credential_admission(
                    set, set.session_id, set.initiator_id,
                    peer_keys, direction, trust, terminal_trust,
                    count - 1, {},
                    peer_ed.private_key, peer_pq.private_key,
                    now, output) && output == sentinel,
                    "Empty terminal request preserves output");

                const std::vector<std::uint8_t> oversized(65537, 1);
                check(!client::build_native_credential_admission(
                    set, set.session_id, set.initiator_id,
                    peer_keys, direction, trust, terminal_trust,
                    count - 1, oversized,
                    peer_ed.private_key, peer_pq.private_key,
                    now, output) && output == sentinel,
                    "Oversized terminal request preserves output");

                check(!client::build_native_credential_admission(
                    set, set.session_id, set.initiator_id,
                    peer_keys, direction, trust, terminal_trust,
                    count, request,
                    peer_ed.private_key, peer_pq.private_key,
                    now, output) && output == sentinel,
                    "Invalid hop index preserves output");
            }
        }
    }

    std::cout << "Assertions passed: " << passed
              << "\nFailures: " << failed << '\n';
    return failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
