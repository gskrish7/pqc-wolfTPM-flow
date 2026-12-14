add_library(pqc_common STATIC common/enrollment_wire.c)
target_include_directories(pqc_common PUBLIC "${CMAKE_SOURCE_DIR}/include")
target_link_libraries(pqc_common PUBLIC ${POC_TLS_LIBS} nanopb)
target_compile_options(pqc_common PRIVATE -Wall -Wextra -Wpedantic)


if(TARGET fwtpm_server)
    add_custom_target(fwtpm DEPENDS fwtpm_server)
endif()

if(POC_WITH_TPM AND UNIX)
    target_sources(pqc_common PRIVATE common/lifecycle.c common/root.c common/identity.c common/issuance.c common/peer.c common/listener.c common/tls.c common/enroll.c)
    target_compile_definitions(pqc_common PRIVATE
        POC_ARTIFACTS="${POC_ARTIFACT_DIR}"
        POC_STATE="${POC_FWTPM_DIR}"
        POC_SERVER="$<TARGET_FILE:fwtpm_server>")
    add_dependencies(pqc_common fwtpm_server)
    add_executable(enrollment-server enrollment-server/main.c)
    target_link_libraries(enrollment-server PRIVATE pqc_common)
    target_compile_options(enrollment-server PRIVATE -Wall -Wextra -Wpedantic)
    add_executable(enrollment-client enrollment-client/main.c)
    target_link_libraries(enrollment-client PRIVATE pqc_common)
    target_compile_options(enrollment-client PRIVATE -Wall -Wextra -Wpedantic)
    add_executable(pki-root pki-root/main.c)
    target_link_libraries(pki-root PRIVATE pqc_common)
    target_compile_options(pki-root PRIVATE -Wall -Wextra -Wpedantic)
    add_executable(pqc-env environment.c)
    target_link_libraries(pqc-env PRIVATE pqc_common)
    target_compile_options(pqc-env PRIVATE -Wall -Wextra -Wpedantic)
endif()
