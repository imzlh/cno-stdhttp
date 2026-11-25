cmake_minimum_required(VERSION 3.16)
project(cno_http_native_tests C)

enable_testing()
find_package(PkgConfig REQUIRED)
pkg_check_modules(NGHTTP2 REQUIRED IMPORTED_TARGET libnghttp2)

get_filename_component(_circu_default "${CMAKE_CURRENT_SOURCE_DIR}/../../circu.js" ABSOLUTE)
set(CIRCU_SOURCE_DIR "${_circu_default}" CACHE PATH "circu.js source tree for native tests")
add_subdirectory("${CIRCU_SOURCE_DIR}/deps/quickjs" "${CMAKE_CURRENT_BINARY_DIR}/quickjs" EXCLUDE_FROM_ALL)

add_executable(h2-native-runtime h2-native-runtime.c ../ext-h2/http2.c)
target_compile_features(h2-native-runtime PRIVATE c_std_11)
target_compile_definitions(h2-native-runtime PRIVATE CJS_STATIC_LINK)
target_include_directories(h2-native-runtime PRIVATE
    "${CIRCU_SOURCE_DIR}/src"
    "${CIRCU_SOURCE_DIR}/deps/libuv/include"
)
target_link_libraries(h2-native-runtime PRIVATE qjs PkgConfig::NGHTTP2)

add_test(NAME h2-native-runtime
    COMMAND h2-native-runtime "${CMAKE_CURRENT_SOURCE_DIR}/h2-native-runtime.js")
set_tests_properties(h2-native-runtime PROPERTIES TIMEOUT 30)
