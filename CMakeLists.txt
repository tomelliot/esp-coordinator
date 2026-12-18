# The following lines of boilerplate have to be in your project's CMakeLists
# in this exact order for cmake to work correctly
cmake_minimum_required(VERSION 3.16)

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(esp-coordinator)

# Multi-target guard. This firmware supports esp32c6 (primary, shipped),
# esp32c5 and esp32h2. CONFIG_IDF_TARGET is intentionally NOT pinned in
# sdkconfig.defaults so one defconfig serves all, which means a bare
# `idf.py build` with no prior `idf.py set-target esp32c6|esp32c5|esp32h2`
# would silently fall back to the IDF default chip. Turn that into a loud,
# immediate failure instead of a wrong-chip image.
if(NOT IDF_TARGET STREQUAL "esp32c6" AND NOT IDF_TARGET STREQUAL "esp32c5" AND NOT IDF_TARGET STREQUAL "esp32h2")
    message(FATAL_ERROR
        "Unsupported IDF_TARGET '${IDF_TARGET}'. "
        "Run 'idf.py set-target esp32c6' (primary), 'idf.py set-target esp32c5' "
        "or 'idf.py set-target esp32h2' first.")
endif()

# See main/CMakeLists.txt: fail the build if a library update renames the function that
# the Green Power proxy intercepts.
if(CONFIG_NCP_GREEN_POWER)
    idf_build_get_property(elf EXECUTABLE)
    add_custom_command(TARGET ${elf} POST_BUILD
        COMMAND ${CMAKE_COMMAND} -DNM=${CMAKE_NM} -DELF=$<TARGET_FILE:${elf}>
                -DSYMBOL=__wrap_zb_gp_mcps_data_indication
                -P ${CMAKE_SOURCE_DIR}/scripts/check_symbol.cmake
        VERBATIM)
endif()
