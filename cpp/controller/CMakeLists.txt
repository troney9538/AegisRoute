# AegisRoute Control Plane Controller executable.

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
