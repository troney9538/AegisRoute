# AegisRoute Control Plane Policy executable.

add_executable(
    aegis-policy
    src/main.cpp
)

target_link_libraries(
    aegis-policy
    PRIVATE
        AegisRoute::Common
        AegisRoute::Control
        AegisRoute::Crypto
        AegisRoute::Persistence
)

target_compile_features(
    aegis-policy
    PRIVATE
        cxx_std_23
)

target_compile_options(
    aegis-policy
    PRIVATE
        -Wall
        -Wextra
        -Wpedantic
        -Werror
)

add_executable(aegis-report-health src/report_health.cpp)
target_include_directories(aegis-report-health PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/../relay/src")
target_link_libraries(aegis-report-health PRIVATE
    AegisRoute::Control AegisRoute::Crypto AegisRoute::Persistence AegisRoute::Protocol)
target_compile_features(aegis-report-health PRIVATE cxx_std_23)
target_compile_options(aegis-report-health PRIVATE -Wall -Wextra -Wpedantic -Werror)
