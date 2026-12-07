find_package(SQLite3 REQUIRED)

include("${CMAKE_CURRENT_SOURCE_DIR}/tests/native_process.cmake")

add_executable(aegis-native-relay-runtime-check tools/native_runtime_check.cpp)
target_compile_features(aegis-native-relay-runtime-check PRIVATE cxx_std_23)
target_compile_options(aegis-native-relay-runtime-check PRIVATE -Wall -Wextra -Wpedantic -Werror)
target_include_directories(aegis-native-relay-runtime-check PRIVATE "${PROJECT_SOURCE_DIR}/cpp/trust/include")
target_link_libraries(aegis-native-relay-runtime-check PRIVATE AegisRoute::Control AegisRoute::Common AegisRoute::Protocol AegisRoute::Crypto AegisRoute::Persistence)

add_executable(
    aegis-relay
    src/main.cpp
)

target_link_libraries(
    aegis-relay
    PRIVATE
        AegisRoute::Control
        AegisRoute::Common
        AegisRoute::Protocol
        AegisRoute::Crypto
        AegisRoute::Persistence
        SQLite3::SQLite3
)

target_compile_features(
    aegis-relay
    PRIVATE
        cxx_std_23
)

add_executable(
    aegis-circuit-state-test
    src/circuit_state_test.cpp
)

target_link_libraries(
    aegis-circuit-state-test
    PRIVATE
        AegisRoute::Control
        AegisRoute::Common
        AegisRoute::Crypto
)

target_compile_features(
    aegis-circuit-state-test
    PRIVATE
        cxx_std_23
)

add_executable(
    aegis-tcp-connect-test
    src/tcp_connect_test.cpp
)

target_compile_features(
    aegis-tcp-connect-test
    PRIVATE
        cxx_std_23
)

target_compile_options(
    aegis-tcp-connect-test
    PRIVATE
        -Wall
        -Wextra
        -Wpedantic
        -Werror
)

add_executable(
    aegis-tcp-connect-timeout-test
    src/tcp_connect_timeout_test.cpp
)

target_compile_features(
    aegis-tcp-connect-timeout-test
    PRIVATE
        cxx_std_23
)

target_compile_options(
    aegis-tcp-connect-timeout-test
    PRIVATE
        -Wall
        -Wextra
        -Wpedantic
        -Werror
)

target_link_options(
    aegis-tcp-connect-timeout-test
    PRIVATE
        "LINKER:--wrap=connect"
        "LINKER:--wrap=poll"
)

add_executable(
    aegis-tcp-connect-ipv6-test
    src/tcp_connect_ipv6_test.cpp
)

target_compile_features(
    aegis-tcp-connect-ipv6-test
    PRIVATE
        cxx_std_23
)

target_compile_options(
    aegis-tcp-connect-ipv6-test
    PRIVATE
        -Wall
        -Wextra
        -Wpedantic
        -Werror
)

add_executable(
    aegis-tcp-endpoint-test
    src/tcp_endpoint_test.cpp
)

target_compile_features(
    aegis-tcp-endpoint-test
    PRIVATE
        cxx_std_23
)

target_compile_options(
    aegis-tcp-endpoint-test
    PRIVATE
        -Wall
        -Wextra
        -Wpedantic
        -Werror
)

# AegisRoute CTest registration for relay tests.
if(BUILD_TESTING)
    add_test(
        NAME aegis-circuit-state-test
        COMMAND aegis-circuit-state-test
    )
    add_test(
        NAME aegis-tcp-connect-test
        COMMAND aegis-tcp-connect-test
    )
    add_test(
        NAME aegis-tcp-connect-timeout-test
        COMMAND aegis-tcp-connect-timeout-test
    )
    add_test(
        NAME aegis-tcp-connect-ipv6-test
        COMMAND aegis-tcp-connect-ipv6-test
    )
    add_test(
        NAME aegis-tcp-endpoint-test
        COMMAND aegis-tcp-endpoint-test
    )
endif()

target_link_libraries(aegis-relay PRIVATE AegisRoute::Control)

if(BUILD_TESTING)
    add_executable(
        aegis-native-forwarding-state-test
        src/native_forwarding_state_test.cpp
    )

    target_link_libraries(
        aegis-native-forwarding-state-test
        PRIVATE
            AegisRoute::Control
            aegis-common
            aegis-crypto
    )

    target_compile_options(
        aegis-native-forwarding-state-test
        PRIVATE -Wall -Wextra -Wpedantic -Werror
    )

    add_test(
        NAME aegis-native-forwarding-state-test
        COMMAND aegis-native-forwarding-state-test
    )
endif()

if(BUILD_TESTING)
    add_executable(
        aegis-native-trust-receiver-test
        src/native_trust_receiver_test.cpp
    )

    target_link_libraries(
        aegis-native-trust-receiver-test
        PRIVATE
            AegisRoute::Control
            AegisRoute::Common
            AegisRoute::Protocol
            AegisRoute::Crypto
    )

    target_compile_features(
        aegis-native-trust-receiver-test
        PRIVATE cxx_std_23
    )

    target_compile_options(
        aegis-native-trust-receiver-test
        PRIVATE -Wall -Wextra -Wpedantic -Werror
    )

    add_test(
        NAME aegis-native-trust-receiver-test
        COMMAND aegis-native-trust-receiver-test
    )
endif()

if(BUILD_TESTING)
    find_package(SQLite3 REQUIRED)

    target_link_libraries(
        aegis-native-trust-receiver-test
        PRIVATE SQLite3::SQLite3
    )
endif()

if(BUILD_TESTING)
    add_executable(
        aegis-native-terminal-session-test
        src/native_terminal_session_test.cpp
    )

    target_link_libraries(
        aegis-native-terminal-session-test
        PRIVATE
            AegisRoute::Control
            AegisRoute::Common
            AegisRoute::Crypto
    )

    target_compile_features(
        aegis-native-terminal-session-test
        PRIVATE cxx_std_23
    )

    target_compile_options(
        aegis-native-terminal-session-test
        PRIVATE -Wall -Wextra -Wpedantic -Werror
    )

    add_test(
        NAME aegis-native-terminal-session-test
        COMMAND aegis-native-terminal-session-test
    )
endif()

# Service-account transport diagnostics used during native deployment.
add_executable(aegis-native-network-probe tools/native_network_probe.cpp)
target_compile_features(aegis-native-network-probe PRIVATE cxx_std_23)
target_compile_options(aegis-native-network-probe PRIVATE -Wall -Wextra -Wpedantic -Werror)
