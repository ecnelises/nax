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

option(NAX_MACOS_PORTABLE "Build static dependencies for standalone macOS binaries" OFF)
find_package(Threads REQUIRED)
if(NOT NAX_MACOS_PORTABLE)
  include(cmake/Dependencies.cmake)
endif()

set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
  completions/nax.bash completions/_nax completions/nax.fish)
file(READ completions/nax.bash NAX_BASH)
file(READ completions/_nax NAX_ZSH)
file(READ completions/nax.fish NAX_FISH)
configure_file(src/completion.cppm.in completion.cppm @ONLY)

add_library(nax_modules STATIC)
target_compile_definitions(nax_modules PRIVATE NAX_PROJECT_VERSION="${PROJECT_VERSION}")
target_compile_features(nax_modules PUBLIC cxx_std_23)
target_sources(nax_modules
  PUBLIC
    FILE_SET CXX_MODULES BASE_DIRS "${CMAKE_CURRENT_SOURCE_DIR}/src" "${CMAKE_CURRENT_BINARY_DIR}" FILES
      "${CMAKE_CURRENT_BINARY_DIR}/completion.cppm"
      src/core.cppm
      src/cpu.cppm
      src/platform.cppm
      src/source.cppm
      src/crypto.cppm
      src/codec.cppm
      src/format.cppm
      src/classifier.cppm
      src/ui.cppm
      src/archive.cppm
      src/query.cppm
      src/legacy.cppm
      src/cli.cppm
)

if(NAX_MACOS_PORTABLE)
  include(cmake/PortableMac.cmake)
else()
  target_link_libraries(nax_modules PUBLIC
    OpenSSL::SSL OpenSSL::Crypto LibArchive::LibArchive ${NAX_ZSTD_TARGET} Threads::Threads)
endif()

if(MSVC)
  target_compile_options(nax_modules PUBLIC /W4 /utf-8)
else()
  target_compile_options(nax_modules PUBLIC -Wall -Wextra -Wpedantic)
endif()

set(_nax_llvm_libcxx_dir "")
if(APPLE AND NOT NAX_MACOS_PORTABLE AND CMAKE_CXX_COMPILER_ID MATCHES "Clang")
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
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  option(NAX_STATIC_GNU_RUNTIME "Link libstdc++ and libgcc into the Linux executables" OFF)
  if(NAX_STATIC_GNU_RUNTIME)
    target_link_options(nax_modules INTERFACE -static-libstdc++ -static-libgcc)
  endif()
endif()
if(APPLE)
  # Rewriting LC_RPATH at install time would invalidate the signed Mach-O.
  set_target_properties(nax PROPERTIES BUILD_WITH_INSTALL_RPATH TRUE)
  set(NAX_SIGNING_ID "com.ecnelises.nax")
  add_custom_command(TARGET nax POST_BUILD
    COMMAND codesign --force --sign - --identifier "${NAX_SIGNING_ID}" "$<TARGET_FILE:nax>"
    VERBATIM)
endif()
if(_nax_llvm_libcxx_dir)
  set_target_properties(nax PROPERTIES INSTALL_RPATH "${_nax_llvm_libcxx_dir}")
endif()

enable_testing()
add_executable(nax_tests tests/nax_tests.cpp)
target_link_libraries(nax_tests PRIVATE nax_modules)
if(_nax_llvm_libcxx_dir)
  set_target_properties(nax_tests PROPERTIES BUILD_RPATH "${_nax_llvm_libcxx_dir}")
endif()
add_test(NAME nax_tests COMMAND nax_tests)
add_test(NAME nax_tests_mapped COMMAND nax_tests)
set_tests_properties(nax_tests nax_tests_mapped PROPERTIES ENVIRONMENT_MODIFICATION "NAX_PASSWORD=unset:")
set_tests_properties(nax_tests_mapped PROPERTIES ENVIRONMENT "NAX_MMAP=1")
find_package(Python3 3.9 QUIET COMPONENTS Interpreter)
if(Python3_Interpreter_FOUND)
  add_test(NAME v1_compatibility COMMAND "${Python3_EXECUTABLE}"
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/compatibility.py" "$<TARGET_FILE:nax>")
  add_test(NAME http_ranges COMMAND "${Python3_EXECUTABLE}"
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/ranges.py" "$<TARGET_FILE:nax>")
  set_tests_properties(http_ranges PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 90)
endif()

include(GNUInstallDirs)
install(TARGETS nax RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(FILES completions/nax.bash DESTINATION ${CMAKE_INSTALL_DATADIR}/bash-completion/completions RENAME nax)
install(FILES completions/_nax DESTINATION ${CMAKE_INSTALL_DATADIR}/zsh/site-functions)
install(FILES completions/nax.fish DESTINATION ${CMAKE_INSTALL_DATADIR}/fish/vendor_completions.d)
configure_file(docs/nax.1.in nax.1 @ONLY)
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/nax.1" DESTINATION "${CMAKE_INSTALL_MANDIR}/man1")
install(FILES README.md LICENSE DESTINATION "${CMAKE_INSTALL_DOCDIR}")
install(FILES docs/FORMAT.md docs/CLI.md docs/BUILD.md DESTINATION "${CMAKE_INSTALL_DOCDIR}/docs")
install(FILES benchmarks/README.md DESTINATION "${CMAKE_INSTALL_DOCDIR}/benchmarks")

add_test(NAME installed_cli COMMAND ${CMAKE_COMMAND}
  "-DCONFIG=$<CONFIG>" -P "${CMAKE_CURRENT_BINARY_DIR}/installed_cli.cmake")
configure_file(tests/installed_cli.cmake.in installed_cli.cmake @ONLY)
find_program(MANDOC_EXECUTABLE mandoc)
if(MANDOC_EXECUTABLE)
  add_test(NAME manual COMMAND "${MANDOC_EXECUTABLE}" -Tlint nax.1)
endif()

include(cmake/Packaging.cmake)

if(NAX_MACOS_PORTABLE)
  add_test(NAME system_libraries_only COMMAND ${CMAKE_COMMAND}
    "-DNAX=$<TARGET_FILE:nax>" "-DIDENTIFIER=${NAX_SIGNING_ID}"
    "-DMIN_OS=${CMAKE_OSX_DEPLOYMENT_TARGET}" -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/portable.cmake")
endif()
