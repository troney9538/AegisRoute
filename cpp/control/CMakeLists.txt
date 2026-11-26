# AegisRoute shared Control Plane library.

add_library(aegis-control INTERFACE)

target_include_directories(
    aegis-control
    INTERFACE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_compile_features(
    aegis-control
    INTERFACE
        cxx_std_23
)

add_library(
    AegisRoute::Control
    ALIAS aegis-control
)

# Control Plane service identity tests.

if(BUILD_TESTING)
    add_executable(
        aegis-control-service-identity-test
        tests/service_identity_test.cpp
    )

    target_link_libraries(
        aegis-control-service-identity-test
        PRIVATE
            AegisRoute::Control
    )

    target_compile_options(
        aegis-control-service-identity-test
        PRIVATE
            -Wall
            -Wextra
            -Wpedantic
            -Werror
            -UNDEBUG
    )

    add_test(
        NAME aegis-control-service-identity-test
        COMMAND aegis-control-service-identity-test
    )
endif()

# AEGIS_STEP12I_B_BEGIN
# Development-only authenticated V2 health-report regression.
# This target does not enable an operational listener.

if(BUILD_TESTING)
    add_executable(
        aegis-health-report-coordinator-v2-test
        tests/health_report_coordinator_v2_test.cpp
    )

    target_link_libraries(
        aegis-health-report-coordinator-v2-test
        PRIVATE
            AegisRoute::Control
            AegisRoute::Persistence
            AegisRoute::Crypto
    )

    target_compile_features(
        aegis-health-report-coordinator-v2-test
        PRIVATE
            cxx_std_23
    )

    target_compile_options(
        aegis-health-report-coordinator-v2-test
        PRIVATE
            -Wall
            -Wextra
            -Wpedantic
            -Werror
            -UNDEBUG
    )

    add_test(
        NAME aegis-health-report-coordinator-v2-test
        COMMAND aegis-health-report-coordinator-v2-test
    )
endif()
# AEGIS_STEP12I_B_END

# AEGIS_STEP13B6_BEGIN
# Development-only trusted reporter credential policy regression.
# No operational Trust service or Controller integration.

if(BUILD_TESTING)
    add_executable(
        aegis-trusted-reporter-registry-v2-test
        tests/trusted_reporter_registry_v2_test.cpp
    )

    target_link_libraries(
        aegis-trusted-reporter-registry-v2-test
        PRIVATE
            AegisRoute::Control
            AegisRoute::Crypto
    )

    target_compile_features(
        aegis-trusted-reporter-registry-v2-test
        PRIVATE
            cxx_std_23
    )

    target_compile_options(
        aegis-trusted-reporter-registry-v2-test
        PRIVATE
            -Wall
            -Wextra
            -Wpedantic
            -Werror
            -UNDEBUG
    )

    add_test(
        NAME aegis-trusted-reporter-registry-v2-test
        COMMAND aegis-trusted-reporter-registry-v2-test
    )
endif()
# AEGIS_STEP13B6_END

# AEGIS_STEP13B14_BEGIN
# Development-only real-registry and coordinator integration.
# Uses an in-memory SQLite database and generated test keys.

if(BUILD_TESTING)
    add_executable(
        aegis-trusted-reporter-coordinator-integration-v2-test
        tests/trusted_reporter_coordinator_integration_v2_test.cpp
    )

    target_link_libraries(
        aegis-trusted-reporter-coordinator-integration-v2-test
        PRIVATE
            AegisRoute::Control
            AegisRoute::Persistence
            AegisRoute::Crypto
    )

    target_compile_features(
        aegis-trusted-reporter-coordinator-integration-v2-test
        PRIVATE
            cxx_std_23
    )

    target_compile_options(
        aegis-trusted-reporter-coordinator-integration-v2-test
        PRIVATE
            -Wall
            -Wextra
            -Wpedantic
            -Werror
            -UNDEBUG
    )

    add_test(
        NAME aegis-trusted-reporter-coordinator-integration-v2-test
        COMMAND aegis-trusted-reporter-coordinator-integration-v2-test
    )
endif()
# AEGIS_STEP13B14_END

# AEGIS_STEP13C53_BEGIN
# Isolated V3 durable credential + real hybrid-signature coordinator test.
if(BUILD_TESTING)
    add_executable(
        aegis-sqlite-trusted-reporter-coordinator-v3-test
        tests/sqlite_trusted_reporter_coordinator_v3_test.cpp
    )

    target_link_libraries(
        aegis-sqlite-trusted-reporter-coordinator-v3-test
        PRIVATE
        AegisRoute::Control
        AegisRoute::Persistence
        AegisRoute::Crypto
    )

    target_compile_features(
        aegis-sqlite-trusted-reporter-coordinator-v3-test
        PRIVATE cxx_std_23
    )

    target_compile_options(
        aegis-sqlite-trusted-reporter-coordinator-v3-test
        PRIVATE
        -Wall -Wextra -Wpedantic -Werror -UNDEBUG
    )

    add_test(
        NAME aegis-sqlite-trusted-reporter-coordinator-v3-test
        COMMAND aegis-sqlite-trusted-reporter-coordinator-v3-test
    )
endif()
# AEGIS_STEP13C53_END


if(BUILD_TESTING)
    add_executable(
        aegis-route-protocol-v2-test
        tests/route_protocol_v2_test.cpp
    )

    target_link_libraries(
        aegis-route-protocol-v2-test
        PRIVATE aegis-control
    )

    target_compile_options(
        aegis-route-protocol-v2-test
        PRIVATE -Wall -Wextra -Wpedantic -Werror -UNDEBUG
    )

    add_test(
        NAME aegis-route-protocol-v2-test
        COMMAND aegis-route-protocol-v2-test
    )
endif()

if(BUILD_TESTING)
    add_executable(
        aegis-route-policy-socket-integration-test
        tests/route_policy_socket_integration_test.cpp
    )

    target_link_libraries(
        aegis-route-policy-socket-integration-test
        PRIVATE aegis-control
    )

    target_compile_options(
        aegis-route-policy-socket-integration-test
        PRIVATE -Wall -Wextra -Wpedantic -Werror -UNDEBUG
    )

    add_test(
        NAME aegis-route-policy-socket-integration-test
        COMMAND aegis-route-policy-socket-integration-test
    )

    set_tests_properties(
        aegis-route-policy-socket-integration-test
        PROPERTIES
        SKIP_RETURN_CODE 77
        LABELS "integration;requires-uid-10001"
    )
endif()
