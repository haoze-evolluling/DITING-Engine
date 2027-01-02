cmake_minimum_required(VERSION 3.28)
project(diting_engine_cpp LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(DITING_BUILD_TESTS "Build host unit tests" ON)
option(DITING_BUILD_SHARED "Build host shared libraries" ON)

set(DITING_INCLUDE_DIRS
  ${CMAKE_CURRENT_SOURCE_DIR}
  ${CMAKE_CURRENT_SOURCE_DIR}/third_party
)

if(MINGW)
  add_compile_options(-static-libgcc -static-libstdc++)
endif()

add_library(diting_common STATIC
  common/unicode.cpp
  common/json.cpp
  common/ffi_abi.cpp
  common/ip_address.cpp
)
target_include_directories(diting_common PUBLIC ${DITING_INCLUDE_DIRS})

function(diting_kernel_object target)
  add_library(${target} OBJECT ${ARGN})
  target_include_directories(${target} PRIVATE ${DITING_INCLUDE_DIRS})
endfunction()

diting_kernel_object(diting_name_obj
  kernels/name/name.cpp
)
add_library(diting_name STATIC $<TARGET_OBJECTS:diting_name_obj>)
target_link_libraries(diting_name PUBLIC diting_common)

diting_kernel_object(diting_request_core_obj
  kernels/request/go_compat.cpp
  kernels/request/rules.cpp
  kernels/request/match_rule.cpp
  kernels/request/rule_index.cpp
  kernels/request/payload.cpp
  kernels/request/ffi.cpp
)
add_library(diting_request_core STATIC $<TARGET_OBJECTS:diting_request_core_obj>)
target_link_libraries(diting_request_core PUBLIC diting_name diting_common)

diting_kernel_object(diting_sniffer_core_obj
  kernels/sniffer/name.cpp
  kernels/sniffer/tls.cpp
  kernels/sniffer/http.cpp
  kernels/sniffer/ports.cpp
  kernels/sniffer/payload.cpp
  kernels/sniffer/classify.cpp
  kernels/sniffer/ffi.cpp
)
add_library(diting_sniffer_core STATIC $<TARGET_OBJECTS:diting_sniffer_core_obj>)
target_link_libraries(diting_sniffer_core PUBLIC diting_name diting_common)

diting_kernel_object(diting_dns_wire_obj
  kernels/dns_wire/bits.cpp
  kernels/dns_wire/name.cpp
  kernels/dns_wire/message.cpp
  kernels/dns_wire/response.cpp
  kernels/dns_wire/chain.cpp
  kernels/dns_wire/key.cpp
  kernels/dns_wire/build_name.cpp
  kernels/dns_wire/build_rdata.cpp
  kernels/dns_wire/build_edns.cpp
  kernels/dns_wire/build_message.cpp
  kernels/dns_wire/build_parse.cpp
)
add_library(diting_dns_wire STATIC $<TARGET_OBJECTS:diting_dns_wire_obj>)
target_link_libraries(diting_dns_wire PUBLIC diting_name diting_common)

if(NOT ANDROID AND DITING_BUILD_SHARED)
  add_library(diting_request_core_shared SHARED
    $<TARGET_OBJECTS:diting_request_core_obj>
    $<TARGET_OBJECTS:diting_name_obj>
    $<TARGET_OBJECTS:diting_common>
  )
  set_target_properties(diting_request_core_shared PROPERTIES
    OUTPUT_NAME diting_request_core
    PREFIX ""
    SUFFIX "${CMAKE_SHARED_LIBRARY_SUFFIX}"
  )
  add_library(diting_sniffer_core_shared SHARED
    $<TARGET_OBJECTS:diting_sniffer_core_obj>
    $<TARGET_OBJECTS:diting_name_obj>
    $<TARGET_OBJECTS:diting_common>
  )
  set_target_properties(diting_sniffer_core_shared PROPERTIES
    OUTPUT_NAME diting_sniffer_core
    PREFIX ""
    SUFFIX "${CMAKE_SHARED_LIBRARY_SUFFIX}"
  )
  if(MINGW)
    target_link_options(diting_request_core_shared PRIVATE
      -Wl,--export-all-symbols
      -static
    )
    target_link_options(diting_sniffer_core_shared PRIVATE
      -Wl,--export-all-symbols
      -static
    )
  endif()
endif()

add_library(diting_engine_cpp STATIC EXCLUDE_FROM_ALL
  common/unicode.cpp
  common/json.cpp
  common/ffi_abi.cpp
  common/ip_address.cpp
  common/wrap_ffi.cpp
  kernels/name/name.cpp
  kernels/name/ffi.cpp
  kernels/request/go_compat.cpp
  kernels/request/rules.cpp
  kernels/request/match_rule.cpp
  kernels/request/rule_index.cpp
  kernels/request/payload.cpp
  kernels/request/wrap_ffi.cpp
  kernels/sniffer/name.cpp
  kernels/sniffer/tls.cpp
  kernels/sniffer/http.cpp
  kernels/sniffer/ports.cpp
  kernels/sniffer/payload.cpp
  kernels/sniffer/classify.cpp
  kernels/sniffer/wrap_ffi.cpp
  kernels/dns_wire/bits.cpp
  kernels/dns_wire/name.cpp
  kernels/dns_wire/message.cpp
  kernels/dns_wire/response.cpp
  kernels/dns_wire/chain.cpp
  kernels/dns_wire/key.cpp
  kernels/dns_wire/build_name.cpp
  kernels/dns_wire/build_rdata.cpp
  kernels/dns_wire/build_edns.cpp
  kernels/dns_wire/build_message.cpp
  kernels/dns_wire/build_parse.cpp
  kernels/dns_wire/wrap_codec.cpp
  kernels/dns_wire/wrap_ffi.cpp
)
target_include_directories(diting_engine_cpp PRIVATE ${DITING_INCLUDE_DIRS})

if(DITING_BUILD_TESTS)
  enable_testing()
  add_executable(diting_cpp_tests
    tests/main.cpp
    tests/name_test.cpp
    tests/request_test.cpp
    tests/sniffer_test.cpp
    tests/sniffer_tls_test.cpp
    tests/dns_wire_test.cpp
    tests/dns_wire_build_test.cpp
    tests/dns_wire_parse_test.cpp
  )
  target_include_directories(diting_cpp_tests PRIVATE ${DITING_INCLUDE_DIRS})
  target_compile_definitions(diting_cpp_tests PRIVATE
    DITING_FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures")
  target_link_libraries(diting_cpp_tests PRIVATE
    diting_name
    diting_request_core
    diting_sniffer_core
    diting_dns_wire
    diting_common
  )
  if(MINGW)
    target_link_options(diting_cpp_tests PRIVATE -static)
  endif()
  add_test(NAME diting_cpp_tests COMMAND diting_cpp_tests)
endif()
