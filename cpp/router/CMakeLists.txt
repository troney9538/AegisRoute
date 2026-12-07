find_package(OpenSSL REQUIRED COMPONENTS SSL)

add_executable(aegis-router
    src/main.cpp
)

target_link_libraries(aegis-router
    PRIVATE
        AegisRoute::Common
        AegisRoute::Protocol
        AegisRoute::Control
        AegisRoute::Crypto
        OpenSSL::SSL
)

target_compile_features(aegis-router PRIVATE cxx_std_23)

find_package(Threads REQUIRED)
add_executable(aegis-native-stream-router src/native_stream_router.cpp)
add_executable(aegis-native-path-probe src/native_path_probe.cpp)
add_executable(aegis-native-boundary-service src/native_boundary_service.cpp)
foreach(target aegis-native-stream-router aegis-native-path-probe aegis-native-boundary-service)
    target_compile_features(${target} PRIVATE cxx_std_23)
    target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic -Werror)
    target_link_libraries(${target} PRIVATE AegisRoute::Control AegisRoute::Protocol AegisRoute::Crypto Threads::Threads)
endforeach()
if(BUILD_TESTING)
    add_executable(aegis-native-stream-router-test tests/native_stream_router_test.cpp)
    target_compile_features(aegis-native-stream-router-test PRIVATE cxx_std_23)
    target_compile_options(aegis-native-stream-router-test PRIVATE -Wall -Wextra -Wpedantic -Werror)
    target_link_libraries(aegis-native-stream-router-test PRIVATE AegisRoute::Control AegisRoute::Protocol AegisRoute::Crypto Threads::Threads)
    add_test(NAME aegis-native-stream-router-test COMMAND aegis-native-stream-router-test)
endif()
