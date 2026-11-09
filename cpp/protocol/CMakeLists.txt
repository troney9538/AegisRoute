add_library(aegis-protocol INTERFACE)

target_include_directories(
    aegis-protocol
    INTERFACE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(
    aegis-protocol
    INTERFACE
        AegisRoute::Common
)

target_compile_features(
    aegis-protocol
    INTERFACE
        cxx_std_23
)

add_library(AegisRoute::Protocol ALIAS aegis-protocol)

add_executable(
    aegis-cell-header-test
    tests/cell_header_test.cpp
)

target_link_libraries(
    aegis-cell-header-test
    PRIVATE
        AegisRoute::Protocol
)
