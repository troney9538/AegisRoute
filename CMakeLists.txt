cmake_minimum_required(VERSION 3.25)

project(
    AegisRoute
    VERSION 0.1.0
    DESCRIPTION "Experimental secure communications and onion-routing research platform"
    LANGUAGES CXX
)

# AegisRoute uses modern C++.
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Export compile commands for development and analysis tools.
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Enable useful compiler warnings during development.
add_compile_options(
    -Wall
    -Wextra
    -Wpedantic
)

message(STATUS "Configuring AegisRoute ${PROJECT_VERSION}")

# Enable CTest infrastructure for automated regression testing.
include(CTest)

add_subdirectory(cpp)
