# AegisRoute Control Plane Controller executable.

# Explicit provisioning utility; not invoked by Controller/client runtime.
add_executable(aegis-native-issuer-identity tools/native_issuer_identity.cpp)
target_compile_features(aegis-native-issuer-identity PRIVATE cxx_std_23)
target_compile_options(aegis-native-issuer-identity PRIVATE -Wall -Wextra -Wpedantic -Werror)
target_link_libraries(aegis-native-issuer-identity PRIVATE
    AegisRoute::Control AegisRoute::Crypto AegisRoute::Protocol)

add_executable(aegis-native-client-identity tools/native_client_identity.cpp)
target_compile_features(aegis-native-client-identity PRIVATE cxx_std_23)
target_compile_options(aegis-native-client-identity PRIVATE -Wall -Wextra -Wpedantic -Werror)
target_link_libraries(aegis-native-client-identity PRIVATE AegisRoute::Crypto)

add_executable(aegis-native-client-enroll tools/native_client_enroll.cpp)
add_executable(aegis-native-client-fetch tools/native_client_fetch.cpp)
add_executable(aegis-native-remote-fetch tools/native_remote_fetch.cpp)
target_compile_features(aegis-native-remote-fetch PRIVATE cxx_std_23)
target_compile_options(aegis-native-remote-fetch PRIVATE -Wall -Wextra -Wpedantic -Werror)
target_include_directories(aegis-native-remote-fetch PRIVATE "${PROJECT_SOURCE_DIR}/cpp/trust/include")
target_link_libraries(aegis-native-remote-fetch PRIVATE AegisRoute::Control AegisRoute::Crypto AegisRoute::Protocol)
target_compile_features(aegis-native-client-fetch PRIVATE cxx_std_23)
target_compile_options(aegis-native-client-fetch PRIVATE -Wall -Wextra -Wpedantic -Werror)
target_include_directories(aegis-native-client-fetch PRIVATE "${PROJECT_SOURCE_DIR}/cpp/trust/include")
target_link_libraries(aegis-native-client-fetch PRIVATE AegisRoute::Control AegisRoute::Crypto AegisRoute::Protocol)
target_compile_features(aegis-native-client-enroll PRIVATE cxx_std_23)
target_compile_options(aegis-native-client-enroll PRIVATE -Wall -Wextra -Wpedantic -Werror)
target_include_directories(aegis-native-client-enroll PRIVATE "${PROJECT_SOURCE_DIR}/cpp/trust/include")
target_link_libraries(aegis-native-client-enroll PRIVATE
    AegisRoute::Control AegisRoute::Crypto AegisRoute::Protocol)

add_executable(
    aegis-controller
    src/main.cpp
    src/native_session_dispatch.cpp
)

target_link_libraries(
    aegis-controller
    PRIVATE
        AegisRoute::Common
        AegisRoute::Control
        AegisRoute::Persistence
        AegisRoute::Crypto
)

target_compile_features(
    aegis-controller
    PRIVATE
        cxx_std_23
)

target_compile_options(
    aegis-controller
    PRIVATE
        -Wall
        -Wextra
        -Wpedantic
        -Werror
)

target_include_directories(aegis-controller PRIVATE
    "${PROJECT_SOURCE_DIR}/cpp/trust/include"
)
target_link_libraries(aegis-controller PRIVATE AegisRoute::Protocol)

if(BUILD_TESTING)
    find_package(Threads REQUIRED)
    add_executable(aegis-native-remote-data-fixture tests/native_remote_data_fixture.cpp)
    target_compile_features(aegis-native-remote-data-fixture PRIVATE cxx_std_23)
    target_compile_options(aegis-native-remote-data-fixture PRIVATE -Wall -Wextra -Wpedantic -Werror)
    target_include_directories(aegis-native-remote-data-fixture PRIVATE "${PROJECT_SOURCE_DIR}/cpp/trust/include")
    target_link_libraries(aegis-native-remote-data-fixture PRIVATE AegisRoute::Control AegisRoute::Crypto AegisRoute::Protocol AegisRoute::Persistence Threads::Threads)
    add_executable(aegis-native-boundary-delivery-test tests/native_boundary_delivery_test.cpp)
    target_compile_features(aegis-native-boundary-delivery-test PRIVATE cxx_std_23)
    target_compile_options(aegis-native-boundary-delivery-test PRIVATE -Wall -Wextra -Wpedantic -Werror)
    target_include_directories(aegis-native-boundary-delivery-test PRIVATE "${PROJECT_SOURCE_DIR}/cpp/trust/include")
    target_link_libraries(aegis-native-boundary-delivery-test PRIVATE AegisRoute::Control AegisRoute::Crypto AegisRoute::Protocol)
    add_test(NAME aegis-native-boundary-delivery-test COMMAND aegis-native-boundary-delivery-test)
    add_executable(aegis-native-controller-circuit-fixture tests/native_controller_circuit_fixture.cpp)
    target_compile_features(aegis-native-controller-circuit-fixture PRIVATE cxx_std_23)
    target_compile_options(aegis-native-controller-circuit-fixture PRIVATE -Wall -Wextra -Wpedantic -Werror)
    target_include_directories(aegis-native-controller-circuit-fixture PRIVATE "${PROJECT_SOURCE_DIR}/cpp/trust/include")
    target_link_libraries(aegis-native-controller-circuit-fixture PRIVATE AegisRoute::Control AegisRoute::Crypto AegisRoute::Protocol AegisRoute::Persistence)
    find_package(Threads REQUIRED)
    add_executable(aegis-native-remote-fixture tests/native_remote_fixture.cpp)
    target_compile_features(aegis-native-remote-fixture PRIVATE cxx_std_23)
    target_compile_options(aegis-native-remote-fixture PRIVATE -Wall -Wextra -Wpedantic -Werror)
    target_include_directories(aegis-native-remote-fixture PRIVATE "${PROJECT_SOURCE_DIR}/cpp/trust/include")
    target_link_libraries(aegis-native-remote-fixture PRIVATE AegisRoute::Control AegisRoute::Crypto AegisRoute::Protocol AegisRoute::Persistence Threads::Threads)
    add_executable(aegis-native-remote-channel-test tests/native_remote_channel_test.cpp)
    target_compile_features(aegis-native-remote-channel-test PRIVATE cxx_std_23)
    target_compile_options(aegis-native-remote-channel-test PRIVATE -Wall -Wextra -Wpedantic -Werror)
    target_include_directories(aegis-native-remote-channel-test PRIVATE "${PROJECT_SOURCE_DIR}/cpp/trust/include")
    target_link_libraries(aegis-native-remote-channel-test PRIVATE AegisRoute::Control AegisRoute::Crypto AegisRoute::Protocol Threads::Threads)
    add_test(NAME aegis-native-remote-channel-test COMMAND aegis-native-remote-channel-test)
    add_executable(aegis-native-credential-trust-fixture tests/native_credential_trust_fixture.cpp)
    target_compile_features(aegis-native-credential-trust-fixture PRIVATE cxx_std_23)
    target_compile_options(aegis-native-credential-trust-fixture PRIVATE -Wall -Wextra -Wpedantic -Werror)
    target_link_libraries(aegis-native-credential-trust-fixture PRIVATE AegisRoute::Control AegisRoute::Crypto AegisRoute::Protocol)
    add_executable(aegis-native-route-input-fixture tests/native_route_input_fixture.cpp)
    target_compile_features(aegis-native-route-input-fixture PRIVATE cxx_std_23)
    target_compile_options(aegis-native-route-input-fixture PRIVATE -Wall -Wextra -Wpedantic -Werror)
    target_include_directories(aegis-native-route-input-fixture PRIVATE "${PROJECT_SOURCE_DIR}/cpp/trust/include")
    target_link_libraries(aegis-native-route-input-fixture PRIVATE
        AegisRoute::Control AegisRoute::Persistence AegisRoute::Crypto)

    add_executable(aegis-native-pending-session-test tests/native_pending_session_test.cpp)
    target_compile_features(aegis-native-pending-session-test PRIVATE cxx_std_23)
    target_compile_options(aegis-native-pending-session-test PRIVATE -Wall -Wextra -Wpedantic -Werror)
    target_include_directories(aegis-native-pending-session-test PRIVATE "${PROJECT_SOURCE_DIR}/cpp/trust/include")
    target_link_libraries(aegis-native-pending-session-test PRIVATE
        AegisRoute::Control AegisRoute::Crypto AegisRoute::Protocol)
    add_test(NAME aegis-native-pending-session-test COMMAND aegis-native-pending-session-test)

    add_executable(aegis-native-session-dispatch-test
        tests/native_session_dispatch_test.cpp
    )
    target_compile_features(aegis-native-session-dispatch-test PRIVATE cxx_std_23)
    target_compile_options(aegis-native-session-dispatch-test PRIVATE
        -Wall -Wextra -Wpedantic -Werror -UNDEBUG
    )
    target_include_directories(aegis-native-session-dispatch-test PRIVATE
        "${PROJECT_SOURCE_DIR}/cpp/trust/include"
    )
    target_link_libraries(aegis-native-session-dispatch-test PRIVATE
        AegisRoute::Control AegisRoute::Common AegisRoute::Protocol AegisRoute::Crypto
    )
    add_test(NAME aegis-native-session-dispatch-test COMMAND aegis-native-session-dispatch-test)
endif()

if(BUILD_TESTING)
    find_package(OpenSSL REQUIRED COMPONENTS SSL)
    find_package(Threads REQUIRED)
    add_executable(aegis-native-http-managed-peer tests/native_http_managed_peer.cpp)
    target_compile_features(aegis-native-http-managed-peer PRIVATE cxx_std_23)
    target_compile_options(aegis-native-http-managed-peer PRIVATE -Wall -Wextra -Wpedantic -Werror)
    target_include_directories(aegis-native-http-managed-peer PRIVATE
        "${PROJECT_SOURCE_DIR}/cpp/trust/include"
        "${PROJECT_SOURCE_DIR}/cpp/relay/src")
    target_link_libraries(aegis-native-http-managed-peer PRIVATE
        AegisRoute::Control AegisRoute::Crypto AegisRoute::Protocol
        AegisRoute::Persistence OpenSSL::SSL Threads::Threads)

    add_executable(aegis-native-sftp-stream-peer tests/native_sftp_stream_peer.cpp)
    target_compile_features(aegis-native-sftp-stream-peer PRIVATE cxx_std_23)
    target_compile_options(aegis-native-sftp-stream-peer PRIVATE -Wall -Wextra -Wpedantic -Werror)
    target_include_directories(aegis-native-sftp-stream-peer PRIVATE
        "${PROJECT_SOURCE_DIR}/cpp/trust/include"
        "${PROJECT_SOURCE_DIR}/cpp/relay/src")
    target_link_libraries(aegis-native-sftp-stream-peer PRIVATE
        AegisRoute::Control AegisRoute::Crypto AegisRoute::Protocol
        AegisRoute::Persistence OpenSSL::SSL Threads::Threads)
endif()
