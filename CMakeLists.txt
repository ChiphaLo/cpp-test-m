cmake_minimum_required(VERSION 3.20)

project(miaospeed_cpp
    VERSION 4.6.0
    DESCRIPTION "C++20 port of miaospeed (AGPL-3.0)"
    LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE RelWithDebInfo CACHE STRING "Build type" FORCE)
endif()

option(MIAOSPEED_BUILD_TESTS "Build unit and end-to-end tests" ON)
option(MIAOSPEED_WITH_QUIC "Build Hysteria2 and TUIC with ngtcp2 and OpenSSL 3.5+" ON)
option(MIAOSPEED_WITH_MAXMINDDB "Enable MaxMind MMDB lookups (needs libmaxminddb)" ON)
set(MIAOSPEED_BUILD_TOKEN "MIAOKO4|580JxAo049R|GEnERAl|1X571R930|T0kEN" CACHE STRING
    "BUILDTOKEN mixed into every signature (upstream default keeps Miaoko compatibility)")
set(MIAOSPEED_VERSION_STRING "4.6.X" CACHE STRING "Version reported as MiaoSpeedVersion")

list(APPEND CMAKE_MODULE_PATH ${CMAKE_CURRENT_SOURCE_DIR}/cmake)
include(Dependencies)
include(EmbedResources)

# --------------------------------------------------------------- resources --
# Optional server certificate pairs for -mtls, like upstream's
# preconfigs/embeded/tls: every <name>.crt with its <name>.key, served in
# the order miaospeed_tls, miaoko, then by name.
set(MIAOSPEED_TLS_DIR "" CACHE PATH "Directory of .crt/.key pairs to embed for -mtls")
set(MIAOSPEED_TLS_BUNDLE ${CMAKE_CURRENT_BINARY_DIR}/tls_pairs.txt)
set(tls_bundle_text "")
if(MIAOSPEED_TLS_DIR)
    file(GLOB tls_crts ${MIAOSPEED_TLS_DIR}/*.crt)
    set(tls_names "")
    foreach(crt ${tls_crts})
        get_filename_component(n ${crt} NAME_WE)
        list(APPEND tls_names ${n})
    endforeach()
    list(SORT tls_names)
    set(tls_ordered "")
    foreach(pref miaospeed_tls miaoko)
        list(FIND tls_names ${pref} idx)
        if(NOT idx EQUAL -1)
            list(APPEND tls_ordered ${pref})
            list(REMOVE_ITEM tls_names ${pref})
        endif()
    endforeach()
    list(APPEND tls_ordered ${tls_names})
    foreach(n ${tls_ordered})
        if(NOT EXISTS ${MIAOSPEED_TLS_DIR}/${n}.key)
            message(FATAL_ERROR "the embedded certificate ${n}.crt has no ${n}.key next to it")
        endif()
        file(READ ${MIAOSPEED_TLS_DIR}/${n}.crt crt_text)
        file(READ ${MIAOSPEED_TLS_DIR}/${n}.key key_text)
        string(APPEND tls_bundle_text "#pair ${n}\n${crt_text}\n${key_text}\n")
    endforeach()
endif()
file(CONFIGURE OUTPUT ${MIAOSPEED_TLS_BUNDLE} CONTENT "${tls_bundle_text}" @ONLY)

miaospeed_embed_resources(miaospeed_resources
    NAMESPACE ms::resources
    FILES
        ca_certificates  ${CMAKE_CURRENT_SOURCE_DIR}/resources/ca-certificates.crt
        predefined_js    ${CMAKE_CURRENT_SOURCE_DIR}/resources/predefined.js
        default_ip_js    ${CMAKE_CURRENT_SOURCE_DIR}/resources/default_ip.js
        default_geoip_js ${CMAKE_CURRENT_SOURCE_DIR}/resources/default_geoip.js
        tls_pairs        ${MIAOSPEED_TLS_BUNDLE})

# ------------------------------------------------------------------ library --
file(GLOB_RECURSE MIAOSPEED_SOURCES CONFIGURE_DEPENDS
    ${CMAKE_CURRENT_SOURCE_DIR}/src/*.cpp)
list(FILTER MIAOSPEED_SOURCES EXCLUDE REGEX ".*/src/cli/main\\.cpp$")
if(NOT MIAOSPEED_WITH_QUIC)
    list(FILTER MIAOSPEED_SOURCES EXCLUDE REGEX ".*/proxy/(quic|quic_jls|quic_shared|shadowquic|masque|h3_tunnel|tuic|hysteria|hysteria2|hysteria2_realm|xhttp_h3)\\.cpp$")
endif()

add_library(miaospeed_lib STATIC ${MIAOSPEED_SOURCES})
target_include_directories(miaospeed_lib PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_compile_definitions(miaospeed_lib PUBLIC
    MIAOSPEED_BUILD_TOKEN="${MIAOSPEED_BUILD_TOKEN}"
    MIAOSPEED_VERSION_STRING="${MIAOSPEED_VERSION_STRING}"
    BOOST_ASIO_NO_DEPRECATED
    BOOST_BEAST_USE_STD_STRING_VIEW)
target_link_libraries(miaospeed_lib PUBLIC
    miaospeed_resources
    miaospeed::boost
    OpenSSL::SSL OpenSSL::Crypto
    ZLIB::ZLIB
    yaml-cpp::yaml-cpp
    miaospeed::quickjs
    miaospeed::nghttp2
    BLAKE3::blake3
    miaospeed::lwip
    Threads::Threads)
if(MIAOSPEED_WITH_QUIC)
    target_link_libraries(miaospeed_lib PUBLIC ngtcp2_crypto_ossl_static)
    target_compile_definitions(miaospeed_lib PUBLIC MIAOSPEED_HAVE_QUIC=1)
endif()
if(MIAOSPEED_WITH_MAXMINDDB AND TARGET miaospeed::maxminddb)
    target_link_libraries(miaospeed_lib PUBLIC miaospeed::maxminddb)
    target_compile_definitions(miaospeed_lib PUBLIC MIAOSPEED_HAVE_MAXMINDDB=1)
endif()
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(miaospeed_lib PRIVATE -Wall -Wextra -Wno-unused-parameter)
endif()

add_executable(miaospeed src/cli/main.cpp)
target_link_libraries(miaospeed PRIVATE miaospeed_lib)

if(MIAOSPEED_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()
