# Dependency resolution: prefer packages installed on the system, fall back to
# FetchContent (git) for the ones that are commonly missing.
include(FetchContent)

find_package(Threads REQUIRED)
find_package(OpenSSL 1.1.1 REQUIRED)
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
