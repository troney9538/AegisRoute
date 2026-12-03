#include <cstdlib>
#include <iostream>

#include <aegis/control/native_grant_authorization.hpp>

using namespace aegis::control;

namespace {
unsigned passed = 0;
unsigned failed = 0;

void check(bool condition, const char* description)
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
    NativeGrantAuthorizationContext context{};
    SignedExtensionGrantV1 token{};

    constexpr std::uint64_t now = 1000;

    check(
        !authorize_native_extension(token, context, now),
        "Unauthenticated allocation denied");

    context.authenticated_allocation = true;

    check(
        !authorize_native_extension(token, context, now),
        "Empty trusted binding denied");

    auto& binding = context.expected_binding;

    binding.issuer_key_id = "test-issuer";
    binding.relay_id = "A2";
    binding.relay_instance_id = "A2-instance";
    binding.next_relay_id = "C3";
    binding.next_relay_instance_id = "C3-instance";
    binding.circuit_id = 41001;
    binding.inventory_generation = 1;
    binding.direction = ExtensionGrantDirection::outbound;
    binding.next_address = "10.250.3.13";
    binding.next_port = 7000;

    token.grant = binding;
    token.grant.expires_at_unix_seconds = now + 10;

    check(
        !authorize_native_extension(token, context, now),
        "Unsigned grant denied");

    token.grant.expires_at_unix_seconds = now;

    check(
        !authorize_native_extension(token, context, now),
        "Expired grant denied");

    token.grant.expires_at_unix_seconds = now + 16;

    check(
        !authorize_native_extension(token, context, now),
        "Excessive remaining grant lifetime denied");

    token.grant.expires_at_unix_seconds = now + 10;

    context.maximum_remaining_lifetime_seconds = 0;

    check(
        !authorize_native_extension(token, context, now),
        "Invalid lifetime policy denied");

    context.maximum_remaining_lifetime_seconds = 15;

    check(
        !authorize_native_extension(token, context, 0),
        "Invalid clock context denied");

    binding.next_relay_id = binding.relay_id;

    check(
        !authorize_native_extension(token, context, now),
        "Self-extension denied");

    binding.next_relay_id = "C3";
    binding.inventory_generation = 0;

    check(
        !authorize_native_extension(token, context, now),
        "Missing trusted inventory generation denied");

    std::cout << "Checks passed: " << passed << '\n';
    std::cout << "Failures: " << failed << '\n';

    return failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
