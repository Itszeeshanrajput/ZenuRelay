if(NOT CMAKE_SCRIPT_MODE_FILE)
    find_package(Python3 REQUIRED COMPONENTS Interpreter)
    set(PORTAL_HTML ${CMAKE_CURRENT_SOURCE_DIR}/portal.html)
    set(PORTAL_GZ ${CMAKE_CURRENT_BINARY_DIR}/portal.html.gz)
    add_custom_command(
        OUTPUT ${PORTAL_GZ}
        COMMAND ${Python3_EXECUTABLE} -c "import gzip,sys; data=open(sys.argv[1],'rb').read(); open(sys.argv[2],'wb').write(gzip.compress(data,9,mtime=0))" ${PORTAL_HTML} ${PORTAL_GZ}
        DEPENDS ${PORTAL_HTML}
        VERBATIM)
    add_custom_target(portal_gz DEPENDS ${PORTAL_GZ})
else()
    set(PORTAL_GZ ${CMAKE_CURRENT_BINARY_DIR}/portal.html.gz)
endif()

idf_component_register(
    SRCS "main.c" "config.c" "logic.c" "wifi_mgr.c" "portal.c" "faultlog.c"
    INCLUDE_DIRS "."
    EMBED_FILES ${PORTAL_GZ}
)
if(NOT CMAKE_SCRIPT_MODE_FILE)
    add_dependencies(${COMPONENT_LIB} portal_gz)
    target_compile_options(${COMPONENT_LIB} PRIVATE -Wall -Wextra -Werror)
    # NAT timeouts + v1.6.5 table 512->256 (headers #ifndef-guarded; IDF tree untouched)
    target_compile_definitions(__idf_lwip PRIVATE IP_NAPT_TIMEOUT_MS_UDP=120000 IP_NAPT_TIMEOUT_MS_ICMP=60000 IP_NAPT_MAX=256)
endif()
