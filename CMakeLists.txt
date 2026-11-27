cmake_minimum_required(VERSION 3.16)
project(netwatch C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(NETWATCH_ENABLE_ASAN "Enable AddressSanitizer (and UBSan on GCC/Clang)" OFF)
option(NETWATCH_BUILD_TESTS "Build unit tests and benchmarks" ON)
option(NETWATCH_USE_NOTCURSES "Use libnotcurses-core TUI backend when available" ON)

include_directories(include src)

set(CORE_SOURCES
    src/pal_thread.c
    src/dns_cache.c
    src/dns_pool.c
    src/tracker_matcher.c
    src/conn_scanner_common.c
    src/tui_app.c
)

if(WIN32)
    list(APPEND CORE_SOURCES
        src/wifi_monitor_win.c
        src/conn_scanner_win.c
        src/ping_probe_win.c
        src/dns_etw_win.c
    )
else()
    list(APPEND CORE_SOURCES
        src/wifi_monitor_linux.c
        src/conn_scanner_linux.c
        src/ping_probe_linux.c
        src/dns_etw_stub.c
    )
endif()

set(USE_NOTCURSES_BACKEND FALSE)
if(NETWATCH_USE_NOTCURSES)
    find_package(PkgConfig QUIET)
    if(PkgConfig_FOUND)
        pkg_check_modules(NOTCURSES QUIET notcurses-core)
        if(NOT NOTCURSES_FOUND)
            pkg_check_modules(NOTCURSES QUIET notcurses)
        endif()
        if(NOTCURSES_FOUND)
            set(USE_NOTCURSES_BACKEND TRUE)
        endif()
    endif()
endif()

if(USE_NOTCURSES_BACKEND)
    message(STATUS "netwatch TUI backend: Notcurses (${NOTCURSES_VERSION})")
    list(APPEND CORE_SOURCES src/tui_notcurses.c)
else()
    message(STATUS "netwatch TUI backend: Zero-Dependency 24-bit VT/Console (60 FPS)")
    list(APPEND CORE_SOURCES src/tui_native.c)
endif()

add_library(netwatch_core STATIC ${CORE_SOURCES})

function(netwatch_apply_flags target_name)
    if(MSVC)
        target_compile_options(${target_name} PRIVATE /W4 /WX)
        target_compile_definitions(${target_name} PRIVATE _CRT_SECURE_NO_WARNINGS WIN32_LEAN_AND_MEAN)
        if(NETWATCH_ENABLE_ASAN)
            target_compile_options(${target_name} PRIVATE /fsanitize=address /Zi)
            target_link_options(${target_name} PRIVATE /DEBUG /INCREMENTAL:NO)
        endif()
    else()
        target_compile_options(${target_name} PRIVATE -Wall -Wextra -Werror)
        if(NETWATCH_ENABLE_ASAN)
            target_compile_options(${target_name} PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
            target_link_options(${target_name} PRIVATE -fsanitize=address,undefined)
        endif()
    endif()
endfunction()

netwatch_apply_flags(netwatch_core)

if(USE_NOTCURSES_BACKEND)
    target_include_directories(netwatch_core PUBLIC ${NOTCURSES_INCLUDE_DIRS})
    target_link_directories(netwatch_core PUBLIC ${NOTCURSES_LIBRARY_DIRS})
    target_link_libraries(netwatch_core PUBLIC ${NOTCURSES_LIBRARIES})
endif()

if(WIN32)
    target_link_libraries(netwatch_core PUBLIC wlanapi iphlpapi ws2_32 psapi advapi32 tdh)
else()
    find_package(Threads REQUIRED)
    target_link_libraries(netwatch_core PUBLIC Threads::Threads)
endif()

add_executable(netwatch src/main.c)
netwatch_apply_flags(netwatch)
target_link_libraries(netwatch PRIVATE netwatch_core)

if(NETWATCH_BUILD_TESTS)
    enable_testing()

    add_executable(test_dns_cache tests/test_dns_cache.c)
    netwatch_apply_flags(test_dns_cache)
    target_link_libraries(test_dns_cache PRIVATE netwatch_core)
    add_test(NAME dns_cache_unit_tests COMMAND test_dns_cache)

    add_executable(test_tracker_matcher tests/test_tracker_matcher.c)
    netwatch_apply_flags(test_tracker_matcher)
    target_link_libraries(test_tracker_matcher PRIVATE netwatch_core)
    add_test(NAME tracker_matcher_unit_tests COMMAND test_tracker_matcher)

    add_executable(bench_netwatch tests/bench_netwatch.c)
    netwatch_apply_flags(bench_netwatch)
    target_link_libraries(bench_netwatch PRIVATE netwatch_core)
endif()
