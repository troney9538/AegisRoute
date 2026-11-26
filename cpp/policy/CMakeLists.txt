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
