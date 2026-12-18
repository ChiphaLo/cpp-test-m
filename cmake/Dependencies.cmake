# Dependency resolution: prefer packages installed on the system, fall back to
# FetchContent (git) for the ones that are commonly missing.
include(FetchContent)

find_package(Threads REQUIRED)
# The native proxy core uses OpenSSL 3 providers and EVP_CIPHER_fetch.
if(MIAOSPEED_WITH_QUIC)
    find_package(OpenSSL 3.5 REQUIRED)
else()
    find_package(OpenSSL 3.0 REQUIRED)
endif()
find_package(ZLIB REQUIRED)

# Boost.Asio / Boost.Beast are header-only.
find_package(Boost 1.81 QUIET CONFIG)
if(NOT Boost_FOUND)
    find_package(Boost 1.81 QUIET)
endif()
if(Boost_FOUND)
    add_library(miaospeed_boost INTERFACE)
    if(TARGET Boost::headers)
        target_link_libraries(miaospeed_boost INTERFACE Boost::headers)
    else()
        target_include_directories(miaospeed_boost INTERFACE ${Boost_INCLUDE_DIRS})
    endif()
else()
    message(STATUS "Boost not found, fetching Boost 1.86 (asio, beast and their deps)")
    set(BOOST_INCLUDE_LIBRARIES asio beast)
    FetchContent_Declare(Boost
        URL https://github.com/boostorg/boost/releases/download/boost-1.86.0/boost-1.86.0-cmake.tar.xz
        DOWNLOAD_EXTRACT_TIMESTAMP ON)
    FetchContent_MakeAvailable(Boost)
    add_library(miaospeed_boost INTERFACE)
    target_link_libraries(miaospeed_boost INTERFACE Boost::asio Boost::beast)
endif()
add_library(miaospeed::boost ALIAS miaospeed_boost)

find_package(yaml-cpp QUIET)
if(NOT TARGET yaml-cpp::yaml-cpp)
    if(TARGET yaml-cpp)
        add_library(yaml-cpp::yaml-cpp ALIAS yaml-cpp)
    else()
        set(YAML_CPP_BUILD_TESTS OFF CACHE BOOL "" FORCE)
        set(YAML_CPP_BUILD_TOOLS OFF CACHE BOOL "" FORCE)
        FetchContent_Declare(yaml-cpp
            GIT_REPOSITORY https://github.com/jbeder/yaml-cpp.git
            GIT_TAG 0.8.0
            GIT_SHALLOW ON)
        FetchContent_MakeAvailable(yaml-cpp)
        if(NOT TARGET yaml-cpp::yaml-cpp)
            add_library(yaml-cpp::yaml-cpp ALIAS yaml-cpp)
        endif()
    endif()
endif()

# QuickJS-ng replaces goja as the script engine. Always built from source.
set(QJS_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
FetchContent_Declare(quickjs
    GIT_REPOSITORY https://github.com/quickjs-ng/quickjs.git
    GIT_TAG v0.10.1
    GIT_SHALLOW ON
    EXCLUDE_FROM_ALL)
FetchContent_MakeAvailable(quickjs)
add_library(miaospeed_quickjs INTERFACE)
target_link_libraries(miaospeed_quickjs INTERFACE qjs)
add_library(miaospeed::quickjs ALIAS miaospeed_quickjs)

# BLAKE3 (Shadowsocks 2022 key derivation). The official C library.
find_package(BLAKE3 QUIET CONFIG)
if(NOT TARGET BLAKE3::blake3)
    set(BLAKE3_USE_TBB OFF CACHE BOOL "" FORCE)
    FetchContent_Declare(blake3
        GIT_REPOSITORY https://github.com/BLAKE3-team/BLAKE3.git
        GIT_TAG 1.5.4
        GIT_SHALLOW ON
        SOURCE_SUBDIR c
        EXCLUDE_FROM_ALL)
    FetchContent_MakeAvailable(blake3)
endif()

# nghttp2 (HTTP/2 framing for the h2 and gRPC transports).
find_path(NGHTTP2_INCLUDE_DIR nghttp2/nghttp2.h)
find_library(NGHTTP2_LIBRARY nghttp2)
add_library(miaospeed_nghttp2 INTERFACE)
if(NGHTTP2_INCLUDE_DIR AND NGHTTP2_LIBRARY)
    target_include_directories(miaospeed_nghttp2 INTERFACE ${NGHTTP2_INCLUDE_DIR})
    target_link_libraries(miaospeed_nghttp2 INTERFACE ${NGHTTP2_LIBRARY})
else()
    message(STATUS "nghttp2 not found, fetching it")
    set(ENABLE_LIB_ONLY ON CACHE BOOL "" FORCE)
    set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
    set(BUILD_STATIC_LIBS ON CACHE BOOL "" FORCE)
    set(ENABLE_DOC OFF CACHE BOOL "" FORCE)
    FetchContent_Declare(nghttp2
        GIT_REPOSITORY https://github.com/nghttp2/nghttp2.git
        GIT_TAG v1.64.0
        GIT_SHALLOW ON
        EXCLUDE_FROM_ALL)
    FetchContent_MakeAvailable(nghttp2)
    target_link_libraries(miaospeed_nghttp2 INTERFACE nghttp2_static)
    target_compile_definitions(miaospeed_nghttp2 INTERFACE NGHTTP2_STATICLIB)
endif()
add_library(miaospeed::nghttp2 ALIAS miaospeed_nghttp2)

# Limit ngtcp2's generic CMake switches to its own subdirectory.
function(miaospeed_add_ngtcp2)
    set(ENABLE_LIB_ONLY ON)
    set(ENABLE_STATIC_LIB ON)
    set(ENABLE_SHARED_LIB OFF)
    set(ENABLE_OPENSSL ON)
    set(BUILD_TESTING OFF)
    FetchContent_Declare(ngtcp2
        URL https://codeload.github.com/ngtcp2/ngtcp2/tar.gz/refs/tags/v1.26.0
        URL_HASH SHA256=bbaa61613f9e79619075f1ce5347f7aa008fd4ee4ffd6964afba4a48ec1dd689
        EXCLUDE_FROM_ALL)
    FetchContent_MakeAvailable(ngtcp2)

    # Brutal uses the internal CC callbacks of this pinned ngtcp2 release.
    # Build the adapter with the same private config.h, flags and struct
    # layout as the library. Leave the fetched files untouched.
    target_sources(ngtcp2_static PRIVATE "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../src/proxy/brutal.c")
    target_include_directories(ngtcp2_static PRIVATE "${ngtcp2_SOURCE_DIR}/lib")
endfunction()
if(MIAOSPEED_WITH_QUIC)
    miaospeed_add_ngtcp2()
endif()

# lwIP: the userspace TCP/IP stack behind WireGuard. Only its core is
# built (no sockets or netconn), with the settings in src/proxy/lwip.
FetchContent_Declare(lwip
    GIT_REPOSITORY https://github.com/lwip-tcpip/lwip.git
    GIT_TAG STABLE-2_2_1_RELEASE
    GIT_SHALLOW ON
    SOURCE_SUBDIR do-not-build
    EXCLUDE_FROM_ALL)
FetchContent_MakeAvailable(lwip)
set(LWIP_CORE ${lwip_SOURCE_DIR}/src/core)
add_library(miaospeed_lwip STATIC
    ${LWIP_CORE}/def.c ${LWIP_CORE}/inet_chksum.c ${LWIP_CORE}/init.c ${LWIP_CORE}/ip.c
    ${LWIP_CORE}/mem.c ${LWIP_CORE}/memp.c ${LWIP_CORE}/netif.c ${LWIP_CORE}/pbuf.c
    ${LWIP_CORE}/raw.c ${LWIP_CORE}/stats.c ${LWIP_CORE}/sys.c ${LWIP_CORE}/tcp.c
    ${LWIP_CORE}/tcp_in.c ${LWIP_CORE}/tcp_out.c ${LWIP_CORE}/timeouts.c ${LWIP_CORE}/udp.c
    ${LWIP_CORE}/ipv4/icmp.c ${LWIP_CORE}/ipv4/ip4.c ${LWIP_CORE}/ipv4/ip4_addr.c
    ${LWIP_CORE}/ipv4/ip4_frag.c
    ${LWIP_CORE}/ipv6/icmp6.c ${LWIP_CORE}/ipv6/inet6.c ${LWIP_CORE}/ipv6/ip6.c
    ${LWIP_CORE}/ipv6/ip6_addr.c ${LWIP_CORE}/ipv6/ip6_frag.c ${LWIP_CORE}/ipv6/nd6.c)
target_include_directories(miaospeed_lwip SYSTEM PUBLIC
    ${lwip_SOURCE_DIR}/src/include
    ${CMAKE_CURRENT_LIST_DIR}/../src/proxy/lwip)
set_target_properties(miaospeed_lwip PROPERTIES POSITION_INDEPENDENT_CODE ON)
add_library(miaospeed::lwip ALIAS miaospeed_lwip)

if(MIAOSPEED_WITH_MAXMINDDB)
    find_path(MAXMINDDB_INCLUDE_DIR maxminddb.h)
    find_library(MAXMINDDB_LIBRARY maxminddb)
    if(MAXMINDDB_INCLUDE_DIR AND MAXMINDDB_LIBRARY)
        add_library(miaospeed_maxminddb INTERFACE)
        target_include_directories(miaospeed_maxminddb INTERFACE ${MAXMINDDB_INCLUDE_DIR})
        target_link_libraries(miaospeed_maxminddb INTERFACE ${MAXMINDDB_LIBRARY})
        add_library(miaospeed::maxminddb ALIAS miaospeed_maxminddb)
    else()
        message(WARNING "libmaxminddb not found: -mmdb support is disabled")
    endif()
endif()

if(MIAOSPEED_BUILD_TESTS)
    find_package(GTest QUIET)
    if(NOT TARGET GTest::gtest_main)
        set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
        FetchContent_Declare(googletest
            GIT_REPOSITORY https://github.com/google/googletest.git
            GIT_TAG v1.14.0
            GIT_SHALLOW ON)
        FetchContent_MakeAvailable(googletest)
    endif()
endif()
