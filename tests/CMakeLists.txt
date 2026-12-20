include(GoogleTest)

file(GLOB UNIT_SOURCES CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/unit/*.cpp)
if(NOT MIAOSPEED_WITH_QUIC)
    list(FILTER UNIT_SOURCES EXCLUDE REGEX "/test_(quic|tuic|hysteria2|brutal)\\.cpp$")
endif()
add_executable(miaospeed_unit_tests ${UNIT_SOURCES})
target_link_libraries(miaospeed_unit_tests PRIVATE miaospeed_lib GTest::gtest_main)
target_compile_definitions(miaospeed_unit_tests PRIVATE
    MIAOSPEED_TEST_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/data")
gtest_discover_tests(miaospeed_unit_tests DISCOVERY_TIMEOUT 60 PROPERTIES LABELS unit)

file(GLOB E2E_SOURCES CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/e2e/*.cpp)
if(E2E_SOURCES)
    add_executable(miaospeed_e2e_tests ${E2E_SOURCES})
    target_link_libraries(miaospeed_e2e_tests PRIVATE miaospeed_lib GTest::gtest_main)
    target_compile_definitions(miaospeed_e2e_tests PRIVATE
        MIAOSPEED_TEST_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/data")
    gtest_discover_tests(miaospeed_e2e_tests DISCOVERY_TIMEOUT 60 PROPERTIES LABELS e2e TIMEOUT 120)
endif()

# Interop: native outbounds against a real mihomo server
# (MIAOSPEED_TEST_MIHOMO=/path/to/mihomo; skipped when unset).
file(GLOB INTEROP_SOURCES CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/interop/*.cpp)
if(NOT MIAOSPEED_WITH_QUIC)
    list(FILTER INTEROP_SOURCES EXCLUDE REGEX "/test_mihomo_quic\\.cpp$")
endif()
if(INTEROP_SOURCES)
    add_executable(miaospeed_interop_tests ${INTEROP_SOURCES})
    target_link_libraries(miaospeed_interop_tests PRIVATE miaospeed_lib GTest::gtest_main)
    target_compile_definitions(miaospeed_interop_tests PRIVATE
        MIAOSPEED_TEST_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/data")
    gtest_discover_tests(miaospeed_interop_tests DISCOVERY_TIMEOUT 60 PROPERTIES LABELS interop TIMEOUT 60)
endif()

# Benchmark driver (not a test): sends one signed request and prints timings.
add_executable(miaospeed_bench_client ${CMAKE_CURRENT_SOURCE_DIR}/bench/bench_client.cpp)
target_link_libraries(miaospeed_bench_client PRIVATE miaospeed_lib)
