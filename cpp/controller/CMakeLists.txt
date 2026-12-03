# AegisRoute Control Plane Controller executable.

add_executable(
    aegis-controller
    src/main.cpp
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
