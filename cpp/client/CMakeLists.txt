find_package(OpenSSL REQUIRED COMPONENTS SSL)

add_executable(
    aegis-client
    src/main.cpp
)

target_include_directories(
    aegis-client PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/../relay/src"
)

target_link_libraries(
    aegis-client
    PRIVATE
        AegisRoute::Common
        AegisRoute::Protocol
        AegisRoute::Crypto
        aegis-control
        OpenSSL::SSL
)

target_compile_features(
    aegis-client
    PRIVATE
        cxx_std_23
)

# Native extension transport lifecycle regression.
add_executable(aegis-native-extension-transport-test
    src/native_extension_transport_test.cpp
)

target_compile_features(
    aegis-native-extension-transport-test PRIVATE cxx_std_23
)

target_compile_options(
    aegis-native-extension-transport-test PRIVATE
    -Wall -Wextra -Wpedantic -Werror
)

add_test(
    NAME aegis-native-extension-transport-test
    COMMAND aegis-native-extension-transport-test
)

# Recursive extension protocol regression.
add_executable(aegis-native-recursive-extension-test
    src/native_recursive_extension_test.cpp
)

target_compile_features(
    aegis-native-recursive-extension-test PRIVATE cxx_std_23
)

target_compile_options(
    aegis-native-recursive-extension-test PRIVATE
    -Wall -Wextra -Wpedantic -Werror
)

target_link_libraries(
    aegis-native-recursive-extension-test PRIVATE
    AegisRoute::Protocol
)

add_test(
    NAME aegis-native-recursive-extension-test
    COMMAND aegis-native-recursive-extension-test
)

add_executable(
    aegis-native-hybrid-data-framing-test
    src/native_hybrid_data_framing_test.cpp
)

target_compile_features(
    aegis-native-hybrid-data-framing-test
    PRIVATE cxx_std_23
)

target_compile_options(
    aegis-native-hybrid-data-framing-test
    PRIVATE -Wall -Wextra -Wpedantic -Werror
)

target_link_libraries(
    aegis-native-hybrid-data-framing-test
    PRIVATE AegisRoute::Protocol
)

add_test(
    NAME aegis-native-hybrid-data-framing-test
    COMMAND aegis-native-hybrid-data-framing-test
)

add_executable(
    aegis-native-circuit-lifecycle-test
    src/native_circuit_lifecycle_test.cpp
)

target_compile_features(
    aegis-native-circuit-lifecycle-test
    PRIVATE cxx_std_23
)

target_compile_options(
    aegis-native-circuit-lifecycle-test
    PRIVATE -Wall -Wextra -Wpedantic -Werror
)

target_link_libraries(
    aegis-native-circuit-lifecycle-test
    PRIVATE
        AegisRoute::Protocol
        AegisRoute::Crypto
)

add_test(
    NAME aegis-native-circuit-lifecycle-test
    COMMAND aegis-native-circuit-lifecycle-test
)

add_executable(
    aegis-native-client-establishment-test
    src/native_client_establishment_test.cpp
)

target_compile_features(
    aegis-native-client-establishment-test
    PRIVATE cxx_std_23
)

target_compile_options(
    aegis-native-client-establishment-test
    PRIVATE -Wall -Wextra -Wpedantic -Werror
)

target_link_libraries(
    aegis-native-client-establishment-test
    PRIVATE AegisRoute::Protocol AegisRoute::Crypto
)

add_test(
    NAME aegis-native-client-establishment-test
    COMMAND aegis-native-client-establishment-test
)

add_executable(
    aegis-native-recursive-retirement-test
    src/native_recursive_retirement_test.cpp
)

target_compile_features(
    aegis-native-recursive-retirement-test
    PRIVATE cxx_std_23
)

target_compile_options(
    aegis-native-recursive-retirement-test
    PRIVATE -Wall -Wextra -Wpedantic -Werror
)

target_link_libraries(
    aegis-native-recursive-retirement-test
    PRIVATE AegisRoute::Protocol AegisRoute::Crypto
)

add_test(
    NAME aegis-native-recursive-retirement-test
    COMMAND aegis-native-recursive-retirement-test
)


# Signed Controller credential assembly and client terminal admission.
add_executable(aegis-native-credentials-test
    src/native_credentials_test.cpp
)
target_compile_features(aegis-native-credentials-test PRIVATE cxx_std_23)
target_compile_options(aegis-native-credentials-test PRIVATE
    -Wall -Wextra -Wpedantic -Werror -UNDEBUG
)
target_link_libraries(aegis-native-credentials-test PRIVATE
    aegis-control AegisRoute::Protocol AegisRoute::Crypto
)
add_test(NAME aegis-native-credentials-test
    COMMAND aegis-native-credentials-test
)
set_tests_properties(aegis-native-credentials-test PROPERTIES TIMEOUT 90)


# Connected-socket credential IPC. Production listener provisioning remains
# separate; this interface introduces no listener or privilege escalation.
add_library(aegis-native-credential-ipc INTERFACE)
target_link_libraries(aegis-native-credential-ipc INTERFACE
    aegis-control AegisRoute::Protocol AegisRoute::Crypto
)
target_include_directories(aegis-native-credential-ipc INTERFACE
    "${PROJECT_SOURCE_DIR}/cpp/trust/include"
)

add_executable(aegis-native-credential-ipc-worker
    src/native_credential_ipc_worker.cpp
)
target_compile_features(aegis-native-credential-ipc-worker PRIVATE cxx_std_23)
target_compile_options(aegis-native-credential-ipc-worker PRIVATE
    -Wall -Wextra -Wpedantic -Werror -UNDEBUG
)
target_link_libraries(aegis-native-credential-ipc-worker PRIVATE
    aegis-native-credential-ipc
)

target_link_libraries(aegis-native-credentials-test PRIVATE
    aegis-native-credential-ipc
)
target_link_libraries(aegis-native-controller-positive-test PRIVATE
    aegis-native-credential-ipc
)
add_dependencies(aegis-native-credentials-test
    aegis-native-credential-ipc-worker
)
add_dependencies(aegis-native-controller-positive-test
    aegis-native-credential-ipc-worker
)


# Compile the hop-session integration through the actual relay and clients.
target_sources(aegis-relay PRIVATE
    "${PROJECT_SOURCE_DIR}/cpp/control/include/aegis/control/native_session_admission.hpp"
)
target_sources(aegis-native-credentials-test PRIVATE
    "${PROJECT_SOURCE_DIR}/cpp/control/include/aegis/control/native_session_admission.hpp"
)
target_sources(aegis-native-credential-ipc-worker PRIVATE
    "${PROJECT_SOURCE_DIR}/cpp/control/include/aegis/control/native_session_admission.hpp"
)


# Shared production client cryptography and credential establishment flow.
target_sources(aegis-client PRIVATE
    src/native_hybrid_client.hpp
    src/native_credential_client_flow.hpp
)
target_sources(aegis-native-credential-ipc-worker PRIVATE
    src/native_hybrid_client.hpp
    src/native_credential_client_flow.hpp
    src/native_hybrid_flow_fixture.hpp
)
