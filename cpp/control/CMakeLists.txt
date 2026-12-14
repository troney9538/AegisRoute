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
    add_test(NAME aegis-reserve-policy-socket-integration-test
             COMMAND aegis-route-policy-socket-integration-test --reserve)
    set_tests_properties(aegis-reserve-policy-socket-integration-test
        PROPERTIES SKIP_RETURN_CODE 77 LABELS "integration;requires-uid-10001" TIMEOUT 30)
endif()

# Native adaptive route allocation.
if(BUILD_TESTING)
    find_package(OpenSSL REQUIRED COMPONENTS Crypto)

    add_executable(aegis-reserve-route-policy-test tests/reserve_route_policy_test.cpp)
    target_link_libraries(aegis-reserve-route-policy-test PRIVATE aegis-control)
    target_compile_options(aegis-reserve-route-policy-test PRIVATE -Wall -Wextra -Wpedantic -Werror -UNDEBUG)
    add_test(NAME aegis-reserve-route-policy-test COMMAND aegis-reserve-route-policy-test)

    add_executable(
        aegis-adaptive-route-allocator-test
        tests/adaptive_route_allocator_test.cpp
    )

    target_link_libraries(
        aegis-adaptive-route-allocator-test
        PRIVATE aegis-control OpenSSL::Crypto
    )

    target_compile_options(
        aegis-adaptive-route-allocator-test
        PRIVATE
        -Wall -Wextra -Wpedantic -Werror -UNDEBUG
    )

    add_test(
        NAME aegis-adaptive-route-allocator-test
        COMMAND aegis-adaptive-route-allocator-test
    )
endif()

add_executable(
    aegis-native-grant-authorization-test
    tests/native_grant_authorization_test.cpp
)

target_link_libraries(
    aegis-native-grant-authorization-test
    PRIVATE aegis-control aegis-crypto
)

target_compile_options(
    aegis-native-grant-authorization-test
    PRIVATE -Wall -Wextra -Wpedantic -Werror -UNDEBUG
)

add_test(
    NAME aegis-native-grant-authorization-test
    COMMAND aegis-native-grant-authorization-test
)

add_executable(
    aegis-native-grant-issuer-test
    tests/native_grant_issuer_test.cpp
)

target_link_libraries(
    aegis-native-grant-issuer-test
    PRIVATE aegis-control aegis-crypto OpenSSL::Crypto
)

target_compile_options(
    aegis-native-grant-issuer-test
    PRIVATE -Wall -Wextra -Wpedantic -Werror -UNDEBUG
)

add_test(
    NAME aegis-native-grant-issuer-test
    COMMAND aegis-native-grant-issuer-test
)

add_executable(
    aegis-native-controller-allocation-test
    tests/native_controller_allocation_test.cpp
)

target_link_libraries(
    aegis-native-controller-allocation-test
    PRIVATE aegis-control aegis-crypto OpenSSL::Crypto
)

target_compile_options(
    aegis-native-controller-allocation-test
    PRIVATE -Wall -Wextra -Wpedantic -Werror -UNDEBUG
)

add_test(
    NAME aegis-native-controller-allocation-test
    COMMAND aegis-native-controller-allocation-test
)

add_executable(
    aegis-native-controller-positive-test
    tests/native_controller_positive_test.cpp
)

target_link_libraries(
    aegis-native-controller-positive-test
    PRIVATE
        aegis-control
        aegis-crypto
        OpenSSL::Crypto
        AegisRoute::Protocol
)

target_compile_options(
    aegis-native-controller-positive-test
    PRIVATE -Wall -Wextra -Wpedantic -Werror -UNDEBUG
)

add_test(
    NAME aegis-native-controller-positive-test
    COMMAND aegis-native-controller-positive-test
)

set_tests_properties(
    aegis-native-controller-positive-test
    PROPERTIES
        SKIP_RETURN_CODE 77
        LABELS "requires-uid-10001"
        TIMEOUT 30
)

add_executable(
    aegis-native-allocation-context-test
    tests/native_allocation_context_test.cpp
)

target_link_libraries(
    aegis-native-allocation-context-test
    PRIVATE aegis-control aegis-crypto OpenSSL::Crypto
            AegisRoute::Persistence
)

target_compile_options(
    aegis-native-allocation-context-test
    PRIVATE -Wall -Wextra -Wpedantic -Werror -UNDEBUG
)

add_test(
    NAME aegis-native-allocation-context-test
    COMMAND aegis-native-allocation-context-test
)


target_link_libraries(
    aegis-native-allocation-context-test
    PRIVATE aegis-protocol
)

# Native authenticated record wire and stream transport.
find_package(Threads REQUIRED)

add_executable(
    aegis-native-boundary-transport-test
    tests/native_boundary_transport_test.cpp
)

target_include_directories(
    aegis-native-boundary-transport-test
    PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(
    aegis-native-boundary-transport-test
    PRIVATE
        aegis-control
        aegis-crypto
        OpenSSL::Crypto
        Threads::Threads
)

target_compile_options(
    aegis-native-boundary-transport-test
    PRIVATE
        -Wall
        -Wextra
        -Wpedantic
        -Werror
        -UNDEBUG
)

add_test(
    NAME aegis-native-boundary-transport-test
    COMMAND aegis-native-boundary-transport-test
)

set_tests_properties(
    aegis-native-boundary-transport-test
    PROPERTIES TIMEOUT 30
)

# AEGIS_NATIVE_BOUNDARY_SESSION_BEGIN
# Development-only managed boundary session regression.
# No operational listener or deployment activation.

if(BUILD_TESTING)
    find_package(Threads REQUIRED)

    add_executable(
        aegis-native-boundary-session-test
        tests/native_boundary_session_test.cpp
    )

    target_link_libraries(
        aegis-native-boundary-session-test
        PRIVATE
            aegis-control
            aegis-crypto
            OpenSSL::Crypto
            Threads::Threads
    )

    target_compile_features(
        aegis-native-boundary-session-test
        PRIVATE cxx_std_23
    )

    target_compile_options(
        aegis-native-boundary-session-test
        PRIVATE
            -Wall
            -Wextra
            -Wpedantic
            -Werror
            -UNDEBUG
    )

    add_test(
        NAME aegis-native-boundary-session-test
        COMMAND aegis-native-boundary-session-test
    )

    set_tests_properties(
        aegis-native-boundary-session-test
        PROPERTIES TIMEOUT 30
    )
endif()

# AEGIS_NATIVE_BOUNDARY_SESSION_END


# UID-sensitive coordinator policy socket regression
# Both policy socket endpoints enforce SO_PEERCRED UID 10001.
# Keep this test registered and execute it under the service UID.
set_property(
    TEST aegis-sqlite-trusted-reporter-coordinator-v3-test
    APPEND PROPERTY LABELS requires-uid-10001
)

# AEGIS_NATIVE_BOUNDARY_ACTIVATION_BEGIN
add_executable(
    aegis-native-boundary-activation-test
    tests/native_boundary_activation_test.cpp
)

target_link_libraries(
    aegis-native-boundary-activation-test
    PRIVATE
    aegis-control
    aegis-crypto
    OpenSSL::Crypto
    Threads::Threads
)

target_compile_features(
    aegis-native-boundary-activation-test
    PRIVATE cxx_std_23
)

target_compile_options(
    aegis-native-boundary-activation-test
    PRIVATE -Wall -Wextra -Wpedantic -Werror
)

add_test(
    NAME aegis-native-boundary-activation-test
    COMMAND aegis-native-boundary-activation-test
)

set_tests_properties(
    aegis-native-boundary-activation-test
    PROPERTIES TIMEOUT 30
)
# AEGIS_NATIVE_BOUNDARY_ACTIVATION_END
