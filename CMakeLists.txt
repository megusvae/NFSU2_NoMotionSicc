cmake_minimum_required(VERSION 3.20)
project(NFSU2_DriftCamera_ASI LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

include(FetchContent)

FetchContent_Declare(
    minhook
    GIT_REPOSITORY https://github.com/TsudaKageyu/minhook.git
    GIT_TAG v1.3.3
)

FetchContent_MakeAvailable(minhook)

add_library(NFSU2_DriftCamera_ASI SHARED src/DriftCameraASI.cpp)

target_include_directories(NFSU2_DriftCamera_ASI PRIVATE
    ${minhook_SOURCE_DIR}/include
)

target_link_libraries(NFSU2_DriftCamera_ASI PRIVATE minhook)

set_target_properties(NFSU2_DriftCamera_ASI PROPERTIES
    PREFIX ""
    OUTPUT_NAME "NFSU2_DriftCamera"
)

if(MSVC)
    target_compile_definitions(NFSU2_DriftCamera_ASI PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()