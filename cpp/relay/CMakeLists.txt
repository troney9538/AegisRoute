add_executable(
    aegis-relay
    src/main.cpp
)

target_link_libraries(
    aegis-relay
    PRIVATE
        AegisRoute::Common
        AegisRoute::Protocol
        AegisRoute::Crypto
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
