cmake_minimum_required(VERSION 3.25)
project(AegisRouteRemoteBootstrapCanary LANGUAGES CXX)
find_package(OpenSSL 4.0 REQUIRED COMPONENTS Crypto)
add_executable(aegis-native-bootstrap-canary native_bootstrap_canary.cpp
 ../crypto/src/ed25519.cpp ../crypto/src/ml_dsa_65.cpp ../crypto/src/hybrid_signature.cpp)
target_compile_features(aegis-native-bootstrap-canary PRIVATE cxx_std_23)
target_compile_options(aegis-native-bootstrap-canary PRIVATE -Wall -Wextra -Wpedantic -Werror)
target_include_directories(aegis-native-bootstrap-canary PRIVATE ../crypto/include)
target_link_libraries(aegis-native-bootstrap-canary PRIVATE OpenSSL::Crypto)
