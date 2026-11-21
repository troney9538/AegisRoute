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
