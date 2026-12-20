# miaospeed_embed_resources(<target> NAMESPACE <ns> FILES <name> <path> ...)
# Turns files into std::string_view constants (replaces Go's //go:embed).
function(miaospeed_embed_resources target)
    cmake_parse_arguments(ARG "" "NAMESPACE" "FILES" ${ARGN})
    set(out_dir ${CMAKE_CURRENT_BINARY_DIR}/generated)
    set(header ${out_dir}/resources/embedded.hpp)
    set(source ${out_dir}/resources/embedded.cpp)
    set(decls "")
    set(inputs "")
    set(args "")
    list(LENGTH ARG_FILES n)
    math(EXPR last "${n} - 1")
    foreach(i RANGE 0 ${last} 2)
        math(EXPR j "${i} + 1")
        list(GET ARG_FILES ${i} name)
        list(GET ARG_FILES ${j} path)
        string(APPEND decls "extern const std::string_view ${name};\n")
        list(APPEND inputs ${path})
        list(APPEND args "${name}=${path}")
    endforeach()
    file(WRITE ${header}.in "#pragma once\n#include <string_view>\nnamespace ${ARG_NAMESPACE} {\n${decls}}\n")
    configure_file(${header}.in ${header} COPYONLY)
    string(REPLACE ";" "|" joined "${args}")
    add_custom_command(
        OUTPUT ${source}
        COMMAND ${CMAKE_COMMAND} -DOUT=${source} -DNS=${ARG_NAMESPACE} "-DITEMS=${joined}"
                -P ${CMAKE_CURRENT_FUNCTION_LIST_DIR}/EmbedResourcesGen.cmake
        DEPENDS ${inputs} ${CMAKE_CURRENT_FUNCTION_LIST_DIR}/EmbedResourcesGen.cmake
        COMMENT "Embedding resources for ${target}"
        VERBATIM)
    add_library(${target} STATIC ${source})
    target_include_directories(${target} PUBLIC ${out_dir})
    target_compile_features(${target} PUBLIC cxx_std_20)
endfunction()
