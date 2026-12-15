if(POC_WITH_TPM)
    add_executable(dependency_smoke dependency_smoke.c)
    target_link_libraries(dependency_smoke PRIVATE pqc_common)
    add_test(NAME dependencies COMMAND dependency_smoke)
    set_tests_properties(dependencies PROPERTIES LABELS M1a)
endif()

add_test(NAME missing_dependency COMMAND ${CMAKE_COMMAND}
    -DROOT=${PROJECT_SOURCE_DIR} -P ${CMAKE_CURRENT_SOURCE_DIR}/missing.cmake)
set_tests_properties(missing_dependency PROPERTIES LABELS M1a)

add_executable(wire_test wire_test.c)
target_link_libraries(wire_test PRIVATE pqc_common)
target_compile_options(wire_test PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME enrollment_wire COMMAND wire_test)
set_tests_properties(enrollment_wire PROPERTIES LABELS M1b)

# Destructive tests are restricted to a dedicated binary-tree fixture.
if(TARGET pqc-env AND POC_ARTIFACT_DIR STREQUAL "${CMAKE_BINARY_DIR}/state"
        AND POC_FWTPM_DIR STREQUAL "${CMAKE_BINARY_DIR}/state/fwtpm")
    add_executable(network_test network_test.c timing.c)
    target_link_libraries(network_test PRIVATE pqc_common)
    add_executable(corrupt_server ../src/https.c corrupt.c)
    target_compile_definitions(corrupt_server PRIVATE PQC_SERVER PQC_PAGE="${PROJECT_SOURCE_DIR}/www/index.html")
    target_link_libraries(corrupt_server PRIVATE pqc_common)
    target_link_options(corrupt_server PRIVATE -Wl,--wrap=wolfTPM2_CryptoDevCb)
    add_test(NAME timing COMMAND network_test "$<TARGET_FILE:pki-root>"
        "$<TARGET_FILE:enrollment-server>" "$<TARGET_FILE:enrollment-client>"
        "$<TARGET_FILE:https-server>" "$<TARGET_FILE:https-client>" "$<TARGET_FILE:corrupt_server>" timing)
    set_tests_properties(timing PROPERTIES LABELS M9 RUN_SERIAL TRUE
        WORKING_DIRECTORY "${POC_ARTIFACT_DIR}" TIMEOUT 120)
    find_program(POC_CURL curl)
    add_test(NAME integration COMMAND network_test "$<TARGET_FILE:pki-root>"
        "$<TARGET_FILE:enrollment-server>" "$<TARGET_FILE:enrollment-client>"
        "$<TARGET_FILE:https-server>" "$<TARGET_FILE:https-client>" "$<TARGET_FILE:corrupt_server>"
        "$<IF:$<BOOL:${POC_CURL}>,${POC_CURL},no-curl>")
    set_tests_properties(integration PROPERTIES LABELS M8 RUN_SERIAL TRUE
        WORKING_DIRECTORY "${POC_ARTIFACT_DIR}" TIMEOUT 60)
    add_test(NAME https COMMAND network_test "$<TARGET_FILE:pki-root>"
        "$<TARGET_FILE:enrollment-server>" "$<TARGET_FILE:enrollment-client>"
        "$<TARGET_FILE:https-server>" "$<TARGET_FILE:https-client>" "$<TARGET_FILE:corrupt_server>")
    set_tests_properties(https PROPERTIES LABELS M7 RUN_SERIAL TRUE
        WORKING_DIRECTORY "${POC_ARTIFACT_DIR}" TIMEOUT 45)
    add_test(NAME enrollment COMMAND network_test "$<TARGET_FILE:pki-root>"
        "$<TARGET_FILE:enrollment-server>" "$<TARGET_FILE:enrollment-client>")
    set_tests_properties(enrollment PROPERTIES LABELS M5b RUN_SERIAL TRUE
        WORKING_DIRECTORY "${POC_ARTIFACT_DIR}" TIMEOUT 45)
    add_executable(issuance_test issuance_test.c)
    target_link_libraries(issuance_test PRIVATE pqc_common)
    add_test(NAME peers COMMAND issuance_test "$<TARGET_FILE:pki-root>" "$<TARGET_FILE:enrollment-client>" peers)
    set_tests_properties(peers PROPERTIES LABELS M6 RUN_SERIAL TRUE
        WORKING_DIRECTORY "${POC_ARTIFACT_DIR}" TIMEOUT 45)
    add_test(NAME issuance COMMAND issuance_test "$<TARGET_FILE:pki-root>" "$<TARGET_FILE:enrollment-client>")
    set_tests_properties(issuance PROPERTIES LABELS M5a RUN_SERIAL TRUE
        WORKING_DIRECTORY "${POC_ARTIFACT_DIR}" TIMEOUT 45)
    add_executable(provision_test provision_test.c)
    target_link_libraries(provision_test PRIVATE pqc_common)
    add_test(NAME device_files COMMAND provision_test "$<TARGET_FILE:enrollment-client>"
        PQC_DEVICE_AUTH enrollment-client/device.blob enrollment-client/device.csr.der)
    set_tests_properties(device_files PROPERTIES LABELS M4 RUN_SERIAL TRUE
        WORKING_DIRECTORY "${POC_ARTIFACT_DIR}" TIMEOUT 45)
    add_test(NAME root_files COMMAND provision_test "$<TARGET_FILE:pki-root>"
        PQC_ROOT_AUTH pki-root/root.blob pki-root/root-ca.crt.pem)
    set_tests_properties(root_files PROPERTIES LABELS M3 RUN_SERIAL TRUE
        WORKING_DIRECTORY "${POC_ARTIFACT_DIR}" TIMEOUT 45)
    add_executable(lifecycle_test lifecycle_test.c)
    target_link_libraries(lifecycle_test PRIVATE pqc_common)
    target_compile_options(lifecycle_test PRIVATE -Wall -Wextra -Wpedantic)
    add_test(NAME lifecycle COMMAND lifecycle_test "$<TARGET_FILE:pqc-env>")
    add_test(NAME csr_callback COMMAND lifecycle_test "$<TARGET_FILE:pqc-env>" csr)
    set_tests_properties(csr_callback PROPERTIES LABELS M4 RUN_SERIAL TRUE
        WORKING_DIRECTORY "${POC_ARTIFACT_DIR}" TIMEOUT 45)
    add_test(NAME root_callback COMMAND lifecycle_test "$<TARGET_FILE:pqc-env>" root)
    set_tests_properties(root_callback PROPERTIES LABELS M3 RUN_SERIAL TRUE
        WORKING_DIRECTORY "${POC_ARTIFACT_DIR}" TIMEOUT 45)
    set_tests_properties(lifecycle PROPERTIES LABELS M2 RUN_SERIAL TRUE
        WORKING_DIRECTORY "${POC_ARTIFACT_DIR}" TIMEOUT 45)
endif()
