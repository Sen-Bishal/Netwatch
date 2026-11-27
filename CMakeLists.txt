cmake_minimum_required(VERSION 3.16)
project(netwatch C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

include_directories(include)

set(SOURCES
    src/main.c
    src/wifi_monitor_win.c
    src/conn_scanner_win.c
    src/ping_probe_win.c
)

add_executable(netwatch ${SOURCES})

if(WIN32)
    target_link_libraries(netwatch PRIVATE wlanapi iphlpapi ws2_32 psapi)
endif()