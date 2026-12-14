file(MAKE_DIRECTORY missing)
file(COPY "${ROOT}/CMakeLists.txt" DESTINATION missing)
execute_process(COMMAND "${CMAKE_COMMAND}" -S missing -B missing/build
    RESULT_VARIABLE rc ERROR_VARIABLE reason)
if(rc EQUAL 0 OR NOT reason MATCHES "Missing nanopb: run git submodule update")
    message(FATAL_ERROR "Unexpected dependency check result: ${rc} ${reason}")
endif()
