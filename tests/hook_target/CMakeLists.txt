# Standalone tests for the code that decides where to install a detour.
# Not part of the UE4SS build, and doesn't need access to the Unreal submodule:
#   cmake -S tests/hook_target -B build_hook_target -G Ninja
#   cmake --build build_hook_target
#   build_hook_target/hook_target_tests.exe
cmake_minimum_required(VERSION 3.22)
project(hook_target_tests CXX C)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")

include(FetchContent)

# Keep the version in sync with deps/third/CMakeLists.txt. It comes with the same version of Zydis.
FetchContent_Declare(
    PolyHook2
    GIT_REPOSITORY https://github.com/stevemk14ebr/PolyHook_2_0.git
    GIT_TAG 298d56210b9d9e66cde8f96481d6053925c6ae15
)
set(POLYHOOK_BUILD_DLL ON CACHE BOOL "" FORCE)
set(POLYHOOK_BUILD_SHARED_LIB OFF CACHE BOOL "" FORCE)
set(POLYHOOK_USE_EXTERNAL_ZYDIS OFF CACHE BOOL "" FORCE)
set(ASMJIT_STATIC ON CACHE BOOL "" FORCE)
FetchContent_MakeAvailable(PolyHook2)

set(REPO_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../..")

add_library(other_module SHARED other_module.cpp)
set_target_properties(other_module PROPERTIES PREFIX "")

add_executable(hook_target_tests
    main.cpp
    "${REPO_ROOT}/deps/first/ASMHelper/src/JumpTracer.cpp"
    "${REPO_ROOT}/UE4SS/src/HookTargetResolver.cpp"
    "${REPO_ROOT}/UE4SS/src/ProcessEventPointerSwap.cpp"
)
target_include_directories(hook_target_tests PRIVATE
    "${REPO_ROOT}/deps/first/ASMHelper/include"
    "${REPO_ROOT}/UE4SS/include"
)
target_compile_definitions(hook_target_tests PRIVATE RC_ASM_HELPER_BUILD_STATIC RC_ASM_HELPER_EXPORTS UNICODE _UNICODE)
target_link_libraries(hook_target_tests PRIVATE PolyHook_2 Zydis)
add_dependencies(hook_target_tests other_module)
