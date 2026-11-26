#include <aegis/control/trusted_reporter_registry_v2.hpp>

#include <algorithm>
#include <cstdint>
#include <iostream>

int main()
{
    using namespace aegis;

    int checks = 0;
    int failures = 0;

    auto check = [&](bool result, const char* label) {
        ++checks;
        if (!result) ++failures;
        std::cout << (result ? "PASS: " : "FAIL: ")
                  << label << '\n';
    };

    auto empty_keys = [](const crypto::HybridPublicKeys& keys) {
        return std::ranges::all_of(
                   keys.ed25519,
                   [](std::uint8_t x) { return x == 0; }) &&
               std::ranges::all_of(
                   keys.ml_dsa_65,
                   [](std::uint8_t x) { return x == 0; });
    };

    control::TrustedReporterRegistryV2 registry;

    control::ReporterCredentialV2 credential;
    credential.reporter_id = "reporter-A";
    credential.version = 1;
    credential.not_before_ms = 1000;
    credential.not_after_ms = 5000;
    credential.authorized_relays.insert("relay-A");

    check(!registry.install(credential),
          "All-zero keys rejected");

    credential.public_keys.ed25519.fill(0x11);
    credential.public_keys.ml_dsa_65.fill(0x22);

    check(registry.install(credential),
          "Credential installed");

    crypto::HybridPublicKeys output{};

    check(
        registry.resolve(
            "reporter-A", "relay-A", 2000, output),
        "Authorized credential resolved");

    check(
        !registry.resolve(
            "reporter-A", "relay-B", 2000, output) &&
        empty_keys(output),
        "Unauthorized relay fails closed");

    check(
        !registry.resolve(
            "reporter-A", "relay-A", 5000, output) &&
        empty_keys(output),
        "Expired credential fails closed");

    auto rotated = credential;
    rotated.version = 2;
    rotated.public_keys.ed25519.fill(0x33);
    rotated.public_keys.ml_dsa_65.fill(0x44);

    check(registry.install(rotated),
          "Credential rotation accepted");

    check(!registry.install(credential),
          "Old credential version rejected");

    check(registry.revoke("reporter-A"),
          "Identity revoked");

    check(
        !registry.resolve(
            "reporter-A", "relay-A", 2000, output) &&
        empty_keys(output),
        "Revoked credential fails closed");

    rotated.version = 3;

    check(!registry.install(rotated),
          "Revoked identity cannot silently reactivate");

    std::cout << "\nChecks: " << checks
              << "\nFailures: " << failures
              << "\nResult: "
              << (failures == 0 ? "PASS" : "FAIL")
              << '\n';

    return failures == 0 ? 0 : 1;
}
