# AegisRoute Development Verification Policy

## Status

AegisRoute is an experimental secure communications and
onion-routing research platform under active development.

Passing the regression gate does not establish production
readiness, anonymity guarantees, or security certification.

## Required Regression Gate

The repository-local regression command is:

    ./scripts/verify-regression.sh

The gate must:

1. Verify that the CMake build directory exists.
2. Verify that BUILD_TESTING is enabled.
3. Build the configured project successfully.
4. Verify the required registered test count.
5. Verify test identities against:
   scripts/expected-tests.txt
6. Execute the registered regression tests.
7. Return a nonzero exit code when a required check fails.

## Test Manifest

The test manifest is:

    scripts/expected-tests.txt

The manifest identifies the currently required regression tests.

Changes to the required test suite must be deliberate and
reviewed alongside the corresponding implementation and tests.

The current baseline contains 22 registered tests.

## Development Workflow

Run the regression gate after changes affecting:

- Cryptographic implementations or key handling
- Protocol formats, parsing, or validation
- Circuit establishment or relay behavior
- Routing or network transport
- Build configuration or test registration

Run the complete gate before proposing a release candidate.

Do not bypass failed tests by disabling BUILD_TESTING,
removing required tests, or changing the manifest solely
to make the gate pass.

## Release Requirements

A successful regression run is necessary but not sufficient
for a production release.

Additional release controls must eventually include:

- Security-focused negative and adversarial testing
- Sanitizer and memory-safety verification
- Dependency and vulnerability review
- Cryptographic protocol and implementation review
- Integration and network failure testing
- Reproducible build and artifact provenance controls
- Explicit release approval

These controls are planned and must not be represented as
implemented until they are operational and verified.

## Continuous Integration

No CI provider is selected at this stage.

Future CI integration should invoke the repository-local
verification gate rather than duplicate its test policy.

## Change Control

Preserve existing source history and test evidence.

Do not deploy experimental changes automatically to running
AegisRoute services.

Production deployment requires separate authorization,
verification, and rollback planning.
