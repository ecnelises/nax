if(NOT APPLE OR NOT CMAKE_SYSTEM_PROCESSOR STREQUAL "arm64")
  message(FATAL_ERROR "Use the portable preset on Apple Silicon")
endif()
if(NOT CMAKE_OSX_DEPLOYMENT_TARGET)
  message(FATAL_ERROR "Set CMAKE_OSX_DEPLOYMENT_TARGET with the portable preset")
endif()

set(deps "${CMAKE_CURRENT_BINARY_DIR}/deps-${CMAKE_OSX_DEPLOYMENT_TARGET}")
set(archives)
foreach(lib IN ITEMS archive ssl crypto zstd lzma lz4)
  list(APPEND archives "${deps}/lib/lib${lib}.a")
endforeach()
add_custom_command(OUTPUT ${archives}
  COMMAND /bin/sh "${CMAKE_CURRENT_SOURCE_DIR}/packaging/macos-deps.sh"
    "${deps}" "${CMAKE_OSX_DEPLOYMENT_TARGET}" "${CMAKE_CURRENT_SOURCE_DIR}/build/macos-sources"
  DEPENDS packaging/macos-deps.sh
  COMMENT "Building static libraries for macOS ${CMAKE_OSX_DEPLOYMENT_TARGET}"
  VERBATIM)
add_custom_target(portable_deps DEPENDS ${archives})
add_dependencies(nax_modules portable_deps)
target_include_directories(nax_modules SYSTEM PRIVATE "${deps}/include")
# Use libc++ headers and runtime from the same Apple SDK.
execute_process(COMMAND xcrun --sdk macosx --show-sdk-path
  OUTPUT_VARIABLE sdk OUTPUT_STRIP_TRAILING_WHITESPACE COMMAND_ERROR_IS_FATAL ANY)
target_compile_options(nax_modules PUBLIC -nostdinc++ -isystem "${sdk}/usr/include/c++/v1")
target_link_options(nax_modules PUBLIC -nostdlib++ -Wl,-dead_strip -Wl,-fatal_warnings)
target_link_libraries(nax_modules PUBLIC c++ ${archives} expat bz2 z iconv Threads::Threads)
install(DIRECTORY "${deps}/licenses/" DESTINATION share/doc/nax/licenses)
