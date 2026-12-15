cmake_minimum_required(VERSION 3.22)
project(pqc_wolftpm_flow VERSION 0.1.0 LANGUAGES C)

include(CTest)
include(GNUInstallDirs)

option(POC_WITH_TPM "Build against the project fwTPM and wolfTPM" ON)
option(POC_BUILD_TESTS "Build POC unit tests" ON)
option(POC_BUILD_DEPS_TESTS "Build upstream dependency test suites" OFF)

option(POC_SANITIZE "Instrument POC and pinned dependencies with ASan and UBSan" OFF)
if(POC_SANITIZE)
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all)
    add_link_options(-fsanitize=address,undefined "$<$<STREQUAL:$<TARGET_PROPERTY:TYPE>,EXECUTABLE>:-no-pie>")
endif()

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
if(UNIX)
    add_compile_definitions(_DEFAULT_SOURCE _POSIX_C_SOURCE=200809L)
endif()

set(POC_ARTIFACT_DIR "${CMAKE_SOURCE_DIR}/artifacts" CACHE PATH
    "Directory for all generated POC artifacts")
set(POC_FWTPM_DIR "${POC_ARTIFACT_DIR}/fwtpm" CACHE PATH
    "Directory for the project-owned fwTPM state")
foreach(dir POC_ARTIFACT_DIR POC_FWTPM_DIR)
    file(REAL_PATH "${${dir}}" resolved)
    cmake_path(IS_PREFIX CMAKE_SOURCE_DIR "${resolved}" NORMALIZE inside)
    if(NOT inside OR resolved STREQUAL CMAKE_SOURCE_DIR)
        message(FATAL_ERROR "Unsafe ${dir}: must be inside the project")
    endif()
endforeach()
if(NOT EXISTS "${CMAKE_SOURCE_DIR}/external/nanopb/src/pb_common.c")
    message(FATAL_ERROR "Missing nanopb: run git submodule update --init --depth 1")
endif()
file(MAKE_DIRECTORY "${POC_FWTPM_DIR}")

if(POC_WITH_TPM)
    foreach(path external/wolfTPM/CMakeLists.txt external/wolfssl/CMakeLists.txt)
        if(NOT EXISTS "${CMAKE_SOURCE_DIR}/${path}")
            message(FATAL_ERROR "Missing required submodule: ${path}; run git submodule update --init --depth 1")
        endif()
    endforeach()

    # Cert and DNS_entry layouts must match across wolfSSL and callers.
    set(WOLFSSL_IP_ALT_NAME yes CACHE BOOL "" FORCE)
    add_compile_definitions(WOLFSSL_ALT_NAMES)
    # Give this project its own shared-memory TIS names. No global TPM or
    # simulator object is opened or cleared by the POC.
    string(SHA256 ipc "${POC_FWTPM_DIR}")
    string(SUBSTRING "${ipc}" 0 16 ipc)
    add_compile_definitions(
        "FWTPM_TIS_SHM_PATH=\"${POC_FWTPM_DIR}/fwtpm.shm\""
        "FWTPM_TIS_SEM_CMD=\"/pqc_${ipc}_cmd\""
        "FWTPM_TIS_SEM_RSP=\"/pqc_${ipc}_rsp\"")

    set(WITH_WOLFSSL_TREE "${CMAKE_SOURCE_DIR}/external/wolfssl" CACHE PATH "" FORCE)
    # SPI selects callback I/O instead of Linux DEVTPM. The fwTPM HAL
    # implements that callback using TIS shared memory.
    set(WOLFTPM_INTERFACE SPI CACHE STRING "" FORCE)
    set(WOLFTPM_BUILD_OUT_OF_TREE yes CACHE STRING "" FORCE)
    set(WOLFTPM_FWTPM "yes" CACHE STRING "" FORCE)
    set(WOLFTPM_V185 "yes" CACHE STRING "" FORCE)
    set(WOLFTPM_EXAMPLES "no" CACHE BOOL "" FORCE)
    set(WOLFSSL_SESSIONCERTS yes CACHE BOOL "" FORCE)
    set(WOLFSSL_TPM "yes" CACHE STRING "" FORCE)
    set(WOLFSSL_MLDSA "yes" CACHE STRING "" FORCE)
    set(WOLFSSL_MLKEM "yes" CACHE STRING "" FORCE)
    set(WOLFSSL_TLS_NO_MLKEM_STANDALONE "no" CACHE STRING "" FORCE)
    set(WOLFSSL_PKCALLBACKS "yes" CACHE STRING "" FORCE)
    set(WOLFSSL_EXAMPLES "no" CACHE STRING "" FORCE)
    set(WOLFSSL_CRYPT_TESTS "no" CACHE STRING "" FORCE)
    set(WOLFSSL_BUILD_TESTS "no" CACHE STRING "" FORCE)

    add_subdirectory(external/wolfTPM "build/deps/wolfTPM" EXCLUDE_FROM_ALL)
    # The pinned build has no standalone SAN generation switch. Its generated
    # options header undefines the compile flag for consumers, so expose the
    # same flag after options.h without editing the dependency tree.
    target_compile_options(wolfssl INTERFACE "$<BUILD_INTERFACE:-include${CMAKE_SOURCE_DIR}/include/pqc/wolf_options.h>")
    # Prefer generated headers over stale in-source options from earlier builds.
    target_include_directories(wolftpm BEFORE PUBLIC "$<BUILD_INTERFACE:${CMAKE_BINARY_DIR}/build/deps/wolfTPM>")
    target_include_directories(fwtpm_server BEFORE PRIVATE "${CMAKE_BINARY_DIR}/build/deps/wolfTPM")
    # Upstream registers two tests even when excluded from the build.
    if(POC_BUILD_DEPS_TESTS)
        add_custom_target(dependency_tests ALL DEPENDS fwtpm_unit_test fwtpm_hal_unit_test)
    elseif(CMAKE_VERSION VERSION_GREATER_EQUAL 3.28)
        set_tests_properties(fwtpm_unit_test fwtpm_hal_unit_test
            DIRECTORY external/wolfTPM PROPERTIES DISABLED TRUE)
    endif()
    if(TARGET fwtpm_server)
        target_compile_definitions(fwtpm_server PRIVATE
            "FWTPM_NV_FILE=\"${POC_FWTPM_DIR}/fwtpm_nv.bin\"")
    endif()
    set(POC_TLS_LIBS wolftpm wolfssl)
endif()

add_library(nanopb STATIC
    external/nanopb/src/pb_common.c
    external/nanopb/src/pb_encode.c
    external/nanopb/src/pb_decode.c)
target_include_directories(nanopb PUBLIC external/nanopb/include)
target_compile_options(nanopb PRIVATE -Wall -Wextra -Wpedantic)

add_subdirectory(src)

if(POC_BUILD_TESTS)
    add_subdirectory(tests)
endif()
