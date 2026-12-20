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

find_package(OpenSSL 3.2 REQUIRED COMPONENTS SSL Crypto)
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
