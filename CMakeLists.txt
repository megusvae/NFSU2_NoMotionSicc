cmake_minimum_required(VERSION 3.28)
project(NFSU2_NoMotionSicc_ASI LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

include(FetchContent)
set(SAFETYHOOK_FETCH_ZYDIS ON CACHE BOOL "Fetch Zydis for SafetyHook" FORCE)
set(SAFETYHOOK_BUILD_DOCS OFF CACHE BOOL "" FORCE)
set(SAFETYHOOK_BUILD_TEST OFF CACHE BOOL "" FORCE)
set(SAFETYHOOK_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(SAFETYHOOK_AMALGAMATE OFF CACHE BOOL "" FORCE)

FetchContent_Declare(
    safetyhook
    GIT_REPOSITORY https://github.com/cursey/safetyhook.git
    GIT_TAG f44cc070a8340f2f26649553c49533475417304d
    GIT_SHALLOW FALSE
)
FetchContent_MakeAvailable(safetyhook)

add_library(NFSU2_NoMotionSicc_ASI SHARED src/NFSU2_NoMotionSicc.cpp)
target_link_libraries(NFSU2_NoMotionSicc_ASI PRIVATE safetyhook::safetyhook)
target_compile_definitions(NFSU2_NoMotionSicc_ASI PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX)
target_compile_options(NFSU2_NoMotionSicc_ASI PRIVATE /W4 /permissive-)

set_target_properties(NFSU2_NoMotionSicc_ASI PROPERTIES
    PREFIX ""
    OUTPUT_NAME "NFSU2NoMotionSicc"
    SUFFIX ".asi"
)

if(NOT CMAKE_SIZEOF_VOID_P EQUAL 4)
    message(FATAL_ERROR "NFSU2NoMotionSicc.asi must be built for 32-bit x86. Configure with -A Win32.")
endif()
