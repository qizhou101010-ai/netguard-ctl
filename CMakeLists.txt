cmake_minimum_required(VERSION 3.16)
project(netguard_ctl VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(NETGUARD_CTL_BUILD_TESTS "Build GoogleTest unit and stress tests" ON)
option(NETGUARD_CTL_BUILD_BENCH "Build M3 closed-loop benchmark generator" ON)
option(NETGUARD_CTL_ENABLE_ASAN "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(NETGUARD_CTL_ENABLE_TSAN "Enable ThreadSanitizer" OFF)

if(NETGUARD_CTL_ENABLE_ASAN AND NETGUARD_CTL_ENABLE_TSAN)
    message(FATAL_ERROR "Cannot enable both ASAN and TSAN in the same build")
endif()

find_package(Threads REQUIRED)

add_library(netguard_ctl_core STATIC
    src/buffer.cpp
    src/channel.cpp
    src/epoll_poller.cpp
    src/timing_wheel.cpp
    src/event_loop.cpp
    src/event_loop_thread.cpp
    src/acceptor.cpp
    src/tcp_connection.cpp
    src/tcp_server.cpp
    src/async_logger.cpp
    src/binary_codec.cpp
    src/http_codec.cpp
    src/control_plane.cpp
)

target_include_directories(netguard_ctl_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_compile_definitions(netguard_ctl_core PUBLIC _GNU_SOURCE)

target_link_libraries(netguard_ctl_core PUBLIC Threads::Threads)

target_compile_options(netguard_ctl_core PUBLIC
    -Wall -Wextra -Wpedantic
)

if(NETGUARD_CTL_ENABLE_ASAN)
    target_compile_options(netguard_ctl_core PUBLIC -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined)
    target_link_options(netguard_ctl_core PUBLIC -fsanitize=address,undefined)
elseif(NETGUARD_CTL_ENABLE_TSAN)
    target_compile_options(netguard_ctl_core PUBLIC -O1 -g -fno-omit-frame-pointer -fsanitize=thread)
    target_link_options(netguard_ctl_core PUBLIC -fsanitize=thread)
endif()

add_executable(netguard-ctl src/main.cpp)
target_link_libraries(netguard-ctl PRIVATE netguard_ctl_core)

if(NETGUARD_CTL_BUILD_BENCH)
    add_executable(ngctl_bench bench/ngctl_bench.cpp)
    target_link_libraries(ngctl_bench PRIVATE netguard_ctl_core)
endif()

add_executable(spsc_arm64_stress tests/spsc_arm64_stress.cpp)
target_include_directories(spsc_arm64_stress PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(spsc_arm64_stress PRIVATE Threads::Threads)
target_compile_options(spsc_arm64_stress PRIVATE -Wall -Wextra -Wpedantic)
if(NETGUARD_CTL_ENABLE_ASAN)
    target_compile_options(spsc_arm64_stress PRIVATE -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined)
    target_link_options(spsc_arm64_stress PRIVATE -fsanitize=address,undefined)
elseif(NETGUARD_CTL_ENABLE_TSAN)
    target_compile_options(spsc_arm64_stress PRIVATE -O1 -g -fno-omit-frame-pointer -fsanitize=thread)
    target_link_options(spsc_arm64_stress PRIVATE -fsanitize=thread)
endif()

if(NETGUARD_CTL_BUILD_TESTS)
    enable_testing()
    find_package(GTest QUIET)
    if(NOT GTest_FOUND)
        include(FetchContent)
        FetchContent_Declare(
            googletest
            URL https://github.com/google/googletest/archive/refs/tags/v1.14.0.zip
            DOWNLOAD_EXTRACT_TIMESTAMP TRUE
        )
        set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
        set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
        FetchContent_MakeAvailable(googletest)
    endif()

    add_executable(netguard_ctl_tests
        tests/test_c1_et_io.cpp
        tests/test_c2_lifecycle.cpp
        tests/test_c3_wakeup_log.cpp
        tests/test_c4_water_wheel.cpp
        tests/test_c5_codecs.cpp
    )
    target_link_libraries(netguard_ctl_tests PRIVATE
        netguard_ctl_core
        GTest::gtest_main
    )
    add_test(NAME netguard_ctl_tests COMMAND netguard_ctl_tests)
endif()
