# cmake -DNM=... -DELF=... -DSYMBOL=... -P check_symbol.cmake
execute_process(COMMAND ${NM} ${ELF} OUTPUT_VARIABLE symbols RESULT_VARIABLE result)
if(NOT result EQUAL 0)
    message(FATAL_ERROR "nm failed on ${ELF}")
endif()
if(NOT symbols MATCHES " [Tt] ${SYMBOL}\n")
    message(FATAL_ERROR "${SYMBOL} is not linked into ${ELF}: the function it wraps is no longer called")
endif()
