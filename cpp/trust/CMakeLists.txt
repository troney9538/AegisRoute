# AegisRoute Control Plane Trust executable.
find_package(Threads REQUIRED)
add_executable(aegis-native-trust-publish tools/native_trust_publish.cpp)
target_compile_features(aegis-native-trust-publish PRIVATE cxx_std_23)
target_compile_options(aegis-native-trust-publish PRIVATE -Wall -Wextra -Wpedantic -Werror)
target_include_directories(aegis-native-trust-publish PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_link_libraries(aegis-native-trust-publish PRIVATE AegisRoute::Control AegisRoute::Crypto AegisRoute::Protocol AegisRoute::Persistence Threads::Threads)

add_executable(
    aegis-trust
    src/main.cpp
)

target_link_libraries(
    aegis-trust
    PRIVATE
        AegisRoute::Common
        AegisRoute::Control
        AegisRoute::Persistence
        AegisRoute::Crypto
)

target_include_directories(
    aegis-trust
    PRIVATE
        ${PROJECT_SOURCE_DIR}/cpp/trust/include
        ${PROJECT_SOURCE_DIR}/cpp/crypto/include
)

target_compile_features(
    aegis-trust
    PRIVATE
        cxx_std_23
)

target_compile_options(
    aegis-trust
    PRIVATE
        -Wall
        -Wextra
        -Wpedantic
        -Werror
)

if(BUILD_TESTING)
    add_executable(aegis-native-authorization-read-probe tests/native_authorization_read_probe.cpp)
    target_compile_features(aegis-native-authorization-read-probe PRIVATE cxx_std_23)
    target_compile_options(aegis-native-authorization-read-probe PRIVATE -Wall -Wextra -Wpedantic -Werror)
    target_link_libraries(aegis-native-authorization-read-probe PRIVATE AegisRoute::Control AegisRoute::Crypto AegisRoute::Protocol AegisRoute::Persistence Threads::Threads)
    add_executable(
        aegis-trust-unix-peer-credentials-v1-test
        tests/unix_peer_credentials_v1_test.cpp
    )

    target_include_directories(
        aegis-trust-unix-peer-credentials-v1-test
        PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/include
    )

    target_compile_features(
        aegis-trust-unix-peer-credentials-v1-test
        PRIVATE
            cxx_std_23
    )

    target_compile_options(
        aegis-trust-unix-peer-credentials-v1-test
        PRIVATE
            -Wall
            -Wextra
            -Wpedantic
            -Werror
    )

    add_test(
        NAME aegis-trust-unix-peer-credentials-v1-test
        COMMAND aegis-trust-unix-peer-credentials-v1-test
    )
endif()

if(BUILD_TESTING)
    add_executable(
        aegis-trust-unix-peer-cross-process-v1-test
        tests/unix_peer_cross_process_v1_test.cpp
    )

    target_include_directories(
        aegis-trust-unix-peer-cross-process-v1-test
        PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/include
    )

    target_compile_features(
        aegis-trust-unix-peer-cross-process-v1-test
        PRIVATE
            cxx_std_23
    )

    target_compile_options(
        aegis-trust-unix-peer-cross-process-v1-test
        PRIVATE
            -Wall
            -Wextra
            -Wpedantic
            -Werror
    )

    add_test(
        NAME aegis-trust-unix-peer-cross-process-v1-test
        COMMAND
            bash
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/run_cross_process_v1_test.sh
            $<TARGET_FILE:aegis-trust-unix-peer-cross-process-v1-test>
    )

    set_tests_properties(
        aegis-trust-unix-peer-cross-process-v1-test
        PROPERTIES
            TIMEOUT 20
    )
endif()

if(BUILD_TESTING)
    add_executable(
        aegis-trust-unix-peer-failure-paths-v1-test
        tests/unix_peer_failure_paths_v1_test.cpp
    )

    target_compile_features(
        aegis-trust-unix-peer-failure-paths-v1-test
        PRIVATE
            cxx_std_23
    )

    target_compile_options(
        aegis-trust-unix-peer-failure-paths-v1-test
        PRIVATE
            -Wall
            -Wextra
            -Wpedantic
            -Werror
    )

    add_test(
        NAME aegis-trust-unix-peer-failure-paths-v1-test
        COMMAND aegis-trust-unix-peer-failure-paths-v1-test
    )

    set_tests_properties(
        aegis-trust-unix-peer-failure-paths-v1-test
        PROPERTIES
            TIMEOUT 10
    )
endif()

# Trust administration protocol framing and validation.
if(BUILD_TESTING)
    add_executable(
        aegis-trust-admin-protocol-v1-test
        tests/admin_protocol_v1_test.cpp
    )

    target_include_directories(
        aegis-trust-admin-protocol-v1-test
        PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/include
    )

    target_compile_features(
        aegis-trust-admin-protocol-v1-test
        PRIVATE
            cxx_std_23
    )

    target_compile_options(
        aegis-trust-admin-protocol-v1-test
        PRIVATE
            -Wall
            -Wextra
            -Wpedantic
            -Werror
    )

    add_test(
        NAME aegis-trust-admin-protocol-v1-test
        COMMAND aegis-trust-admin-protocol-v1-test
    )
endif()

# Bounded Trust administration socket I/O tests.
if(BUILD_TESTING)
    find_package(Threads REQUIRED)

    add_executable(
        aegis-trust-admin-socket-io-v1-test
        tests/admin_socket_io_v1_test.cpp
    )

    target_include_directories(
        aegis-trust-admin-socket-io-v1-test
        PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/include
    )

    target_compile_features(
        aegis-trust-admin-socket-io-v1-test
        PRIVATE
            cxx_std_23
    )

    target_compile_options(
        aegis-trust-admin-socket-io-v1-test
        PRIVATE
            -Wall
            -Wextra
            -Wpedantic
            -Werror
    )

    target_link_libraries(
        aegis-trust-admin-socket-io-v1-test
        PRIVATE
            Threads::Threads
    )

    add_test(
        NAME aegis-trust-admin-socket-io-v1-test
        COMMAND aegis-trust-admin-socket-io-v1-test
    )
endif()

# Trust authenticated status dispatch tests.
if(BUILD_TESTING)
    add_executable(
        aegis-trust-admin-status-dispatch-v1-test
        tests/admin_status_dispatch_v1_test.cpp
    )

    target_include_directories(
        aegis-trust-admin-status-dispatch-v1-test
        PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/include
    )

    target_compile_features(
        aegis-trust-admin-status-dispatch-v1-test
        PRIVATE
            cxx_std_23
    )

    target_compile_options(
        aegis-trust-admin-status-dispatch-v1-test
        PRIVATE
            -Wall
            -Wextra
            -Wpedantic
            -Werror
    )

    add_test(
        NAME aegis-trust-admin-status-dispatch-v1-test
        COMMAND aegis-trust-admin-status-dispatch-v1-test
    )
endif()

# Trust bounded status-response tests.
if(BUILD_TESTING)
    add_executable(
        aegis-trust-admin-status-response-v1-test
        tests/admin_status_response_v1_test.cpp
    )

    target_include_directories(
        aegis-trust-admin-status-response-v1-test
        PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/include
    )

    target_compile_features(
        aegis-trust-admin-status-response-v1-test
        PRIVATE
            cxx_std_23
    )

    target_compile_options(
        aegis-trust-admin-status-response-v1-test
        PRIVATE
            -Wall
            -Wextra
            -Wpedantic
            -Werror
    )

    add_test(
        NAME aegis-trust-admin-status-response-v1-test
        COMMAND aegis-trust-admin-status-response-v1-test
    )
endif()

# Trust runtime status authorization tests.
if(BUILD_TESTING)
    add_executable(
        aegis-trust-runtime-status-authorization-v1-test
        tests/runtime_status_authorization_v1_test.cpp
    )

    target_include_directories(
        aegis-trust-runtime-status-authorization-v1-test
        PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/include
    )

    target_compile_features(
        aegis-trust-runtime-status-authorization-v1-test
        PRIVATE
            cxx_std_23
    )

    target_compile_options(
        aegis-trust-runtime-status-authorization-v1-test
        PRIVATE
            -Wall
            -Wextra
            -Wpedantic
            -Werror
    )

    add_test(
        NAME aegis-trust-runtime-status-authorization-v1-test
        COMMAND aegis-trust-runtime-status-authorization-v1-test
    )
endif()
