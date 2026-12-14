# Explicit opt-in: test-only entry points do not alter aegis-relay startup.
option(AEGIS_BUILD_NATIVE_PROCESS_TEST "Build isolated native process harness" OFF)
if(BUILD_TESTING AND AEGIS_BUILD_NATIVE_PROCESS_TEST)
    find_package(OpenSSL REQUIRED COMPONENTS SSL Crypto)
    add_executable(aegis-native-process-worker tests/native_process_worker.cpp)
    add_executable(aegis-native-process-test tests/native_process_test.cpp)
    add_executable(aegis-controller-circuit-worker tests/controller_circuit_worker.cpp)
    add_executable(aegis-controller-circuit-client tests/controller_circuit_client.cpp)
    add_executable(aegis-native-remote-data-worker tests/native_remote_data_worker.cpp)
    add_executable(aegis-native-remote-data-peer ../controller/tools/native_remote_data_peer.cpp)
    foreach(target aegis-native-remote-data-peer aegis-native-remote-data-worker aegis-native-process-worker aegis-native-process-test aegis-controller-circuit-worker aegis-controller-circuit-client)
        target_compile_features(${target} PRIVATE cxx_std_23)
        target_include_directories(${target} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
        target_link_libraries(${target} PRIVATE
            AegisRoute::Control AegisRoute::Common AegisRoute::Protocol
            AegisRoute::Crypto AegisRoute::Persistence SQLite3::SQLite3 OpenSSL::SSL)
    endforeach()
    add_dependencies(aegis-native-process-test aegis-native-process-worker)
    # Invoked by run-native-process-test.sh after provisioning a protected
    # storage-policy file. Ordinary CTest runs do not need elevated setup.
endif()
