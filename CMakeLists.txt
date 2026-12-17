cmake_minimum_required(VERSION 3.28)

if(CMAKE_HOST_APPLE AND NOT CMAKE_OSX_SYSROOT AND NOT DEFINED ENV{SDKROOT})
  execute_process(
    COMMAND xcrun --show-sdk-path
    OUTPUT_VARIABLE _nax_osx_sdk
    OUTPUT_STRIP_TRAILING_WHITESPACE
    ERROR_QUIET
  )
  if(_nax_osx_sdk AND EXISTS "${_nax_osx_sdk}")
    set(CMAKE_OSX_SYSROOT "${_nax_osx_sdk}" CACHE PATH "macOS SDK path")
  endif()
endif()

if(CMAKE_CXX_COMPILER)
  get_filename_component(_nax_cxx_dir "${CMAKE_CXX_COMPILER}" DIRECTORY)
  get_filename_component(_nax_cxx_name "${CMAKE_CXX_COMPILER}" NAME)
  if(_nax_cxx_name MATCHES "clang" AND EXISTS "${_nax_cxx_dir}/clang-scan-deps")
    set(CMAKE_CXX_COMPILER_CLANG_SCAN_DEPS "${_nax_cxx_dir}/clang-scan-deps" CACHE FILEPATH "" FORCE)
  endif()
endif()

project(nax VERSION 0.1.0 LANGUAGES CXX)

if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  get_filename_component(_nax_cxx_dir "${CMAKE_CXX_COMPILER}" DIRECTORY)
  if(EXISTS "${_nax_cxx_dir}/clang-scan-deps")
    get_filename_component(_nax_scan_dir "${CMAKE_CXX_COMPILER_CLANG_SCAN_DEPS}" DIRECTORY)
    if(NOT _nax_scan_dir STREQUAL _nax_cxx_dir)
      set(CMAKE_CXX_COMPILER_CLANG_SCAN_DEPS "${_nax_cxx_dir}/clang-scan-deps" CACHE FILEPATH "" FORCE)
    endif()
  endif()
endif()

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(APPLE)
  foreach(_hb_prefix IN ITEMS
      "/opt/homebrew/opt/libarchive"
      "/opt/homebrew/opt/openssl@3"
      "/opt/homebrew/opt/zstd"
      "/opt/homebrew")
    if(EXISTS "${_hb_prefix}")
      list(APPEND CMAKE_PREFIX_PATH "${_hb_prefix}")
    endif()
  endforeach()
endif()

find_package(Threads REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(LibArchive REQUIRED)

find_package(zstd CONFIG QUIET)
if(TARGET zstd::libzstd_shared)
  set(NAX_ZSTD_TARGET zstd::libzstd_shared)
elseif(TARGET zstd::libzstd_static)
  set(NAX_ZSTD_TARGET zstd::libzstd_static)
else()
  find_package(PkgConfig QUIET)
  if(PkgConfig_FOUND)
    pkg_check_modules(PC_ZSTD QUIET IMPORTED_TARGET libzstd)
  endif()
  if(TARGET PkgConfig::PC_ZSTD)
    set(NAX_ZSTD_TARGET PkgConfig::PC_ZSTD)
  else()
    find_path(ZSTD_INCLUDE_DIR NAMES zstd.h)
    find_library(ZSTD_LIBRARY NAMES zstd zstd_static libzstd)
    if(NOT ZSTD_INCLUDE_DIR OR NOT ZSTD_LIBRARY)
      message(FATAL_ERROR "Could not find zstd headers and library")
    endif()
    add_library(nax_zstd UNKNOWN IMPORTED)
    set_target_properties(nax_zstd PROPERTIES
      IMPORTED_LOCATION "${ZSTD_LIBRARY}"
      INTERFACE_INCLUDE_DIRECTORIES "${ZSTD_INCLUDE_DIR}"
    )
    set(NAX_ZSTD_TARGET nax_zstd)
  endif()
endif()

set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
  completions/nax.bash completions/_nax completions/nax.fish)
file(READ completions/nax.bash NAX_BASH)
file(READ completions/_nax NAX_ZSH)
file(READ completions/nax.fish NAX_FISH)
configure_file(src/completion.cppm.in completion.cppm @ONLY)

add_library(nax_modules STATIC)
target_compile_features(nax_modules PUBLIC cxx_std_23)
target_sources(nax_modules
  PUBLIC
    FILE_SET CXX_MODULES BASE_DIRS "${CMAKE_CURRENT_SOURCE_DIR}/src" "${CMAKE_CURRENT_BINARY_DIR}" FILES
      "${CMAKE_CURRENT_BINARY_DIR}/completion.cppm"
      src/core.cppm
      src/platform.cppm
      src/crypto.cppm
      src/codec.cppm
      src/format.cppm
      src/classifier.cppm
      src/ui.cppm
      src/archive.cppm
      src/legacy.cppm
      src/cli.cppm
)

target_link_libraries(nax_modules
  PUBLIC
    OpenSSL::Crypto
    LibArchive::LibArchive
    ${NAX_ZSTD_TARGET}
    Threads::Threads
)

if(MSVC)
  target_compile_options(nax_modules PUBLIC /W4 /utf-8)
else()
  target_compile_options(nax_modules PUBLIC -Wall -Wextra -Wpedantic)
endif()

set(_nax_llvm_libcxx_dir "")
if(APPLE AND CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  get_filename_component(_nax_cxx_dir "${CMAKE_CXX_COMPILER}" DIRECTORY)
  get_filename_component(_nax_llvm_libcxx_dir "${_nax_cxx_dir}/../lib/c++" REALPATH)
  if(EXISTS "${_nax_llvm_libcxx_dir}")
    target_link_directories(nax_modules PUBLIC "${_nax_llvm_libcxx_dir}")
  else()
    set(_nax_llvm_libcxx_dir "")
  endif()
endif()

add_executable(nax src/main.cpp)
target_link_libraries(nax PRIVATE nax_modules)
if(_nax_llvm_libcxx_dir)
  set_target_properties(nax PROPERTIES BUILD_RPATH "${_nax_llvm_libcxx_dir}")
endif()

enable_testing()
add_executable(nax_tests tests/nax_tests.cpp)
target_link_libraries(nax_tests PRIVATE nax_modules)
if(_nax_llvm_libcxx_dir)
  set_target_properties(nax_tests PROPERTIES BUILD_RPATH "${_nax_llvm_libcxx_dir}")
endif()
add_test(NAME nax_tests COMMAND nax_tests)

include(GNUInstallDirs)
install(TARGETS nax RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(FILES completions/nax.bash DESTINATION ${CMAKE_INSTALL_DATADIR}/bash-completion/completions RENAME nax)
install(FILES completions/_nax DESTINATION ${CMAKE_INSTALL_DATADIR}/zsh/site-functions)
install(FILES completions/nax.fish DESTINATION ${CMAKE_INSTALL_DATADIR}/fish/vendor_completions.d)
