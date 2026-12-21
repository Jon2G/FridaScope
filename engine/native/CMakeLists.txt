cmake_minimum_required(VERSION 3.22.1)
project(fridascope_jni C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

if(ANDROID)
    set(FRIDA_DEVKIT_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../.frida-devkit/android-arm64")
elseif(WIN32)
    set(FRIDA_DEVKIT_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../.frida-devkit/windows-x86_64")
else()
    set(FRIDA_DEVKIT_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../.frida-devkit/linux-x86_64")
endif()

if(NOT EXISTS "${FRIDA_DEVKIT_DIR}/frida-core.h")
    message(FATAL_ERROR "Missing frida-core-devkit at ${FRIDA_DEVKIT_DIR}. Run scripts/fetch-frida-devkit.ps1 first.")
endif()

add_library(fridascope_jni SHARED
    frida_bridge_jni.c
)

target_include_directories(fridascope_jni PRIVATE "${FRIDA_DEVKIT_DIR}")

if(ANDROID)
    target_compile_definitions(fridascope_jni PRIVATE ANDROID)
    target_compile_options(fridascope_jni PRIVATE
        -ffunction-sections
        -fdata-sections
        -fvisibility=hidden
        -Wall
        -Wextra
        -Wno-unused-parameter
    )
    target_link_libraries(fridascope_jni PRIVATE
        "${FRIDA_DEVKIT_DIR}/libfrida-core.a"
        log
        m
        dl
        atomic
    )
    target_link_options(fridascope_jni PRIVATE
        -Wl,-z,max-page-size=16384
        -Wl,--gc-sections
        -Wl,--exclude-libs,ALL
        -Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/fridascope_jni.map
    )
elseif(WIN32)
    target_link_libraries(fridascope_jni PRIVATE
        "${FRIDA_DEVKIT_DIR}/frida-core.lib"
        ws2_32
        dnsapi
        iphlpapi
        shlwapi
        psapi
        crypt32
        advapi32
        ole32
        user32
        secur32
        setupapi
        shell32
        winmm
    )
else()
    target_compile_options(fridascope_jni PRIVATE
        -ffunction-sections
        -fdata-sections
        -fvisibility=hidden
        -Wall
        -Wextra
    )
    target_link_libraries(fridascope_jni PRIVATE
        "${FRIDA_DEVKIT_DIR}/libfrida-core.a"
        m
        dl
        pthread
        resolv
    )
    target_link_options(fridascope_jni PRIVATE
        -Wl,-z,max-page-size=16384
        -Wl,--gc-sections
        -Wl,--exclude-libs,ALL
        -Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/fridascope_jni.map
    )
endif()
