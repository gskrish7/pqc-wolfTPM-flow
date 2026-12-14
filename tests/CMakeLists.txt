if(POC_WITH_TPM)
    add_executable(dependency_smoke dependency_smoke.c)
    target_link_libraries(dependency_smoke PRIVATE pqc_common)
    add_test(NAME dependencies COMMAND dependency_smoke)
    set_tests_properties(dependencies PROPERTIES LABELS M1a)
endif()

add_test(NAME missing_dependency COMMAND ${CMAKE_COMMAND}
    -DROOT=${PROJECT_SOURCE_DIR} -P ${CMAKE_CURRENT_SOURCE_DIR}/missing.cmake)
set_tests_properties(missing_dependency PROPERTIES LABELS M1a)
