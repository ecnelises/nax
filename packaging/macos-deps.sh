#!/bin/sh
# Build all static libraries for the same deployment target as the executable.
set -eu
prefix=$1
export MACOSX_DEPLOYMENT_TARGET=$2
cache=$3
export CC=/opt/homebrew/opt/llvm@21/bin/clang
export SDKROOT="$(xcrun --sdk macosx --show-sdk-path)"
export CFLAGS="-O2 -mmacosx-version-min=$MACOSX_DEPLOYMENT_TARGET"
jobs=${NAX_JOBS:-6}
mkdir -p "$prefix/lib" "$prefix/include" "$prefix/licenses" "$cache"
work=$(mktemp -d "$prefix/src.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
cd "$work"

fetch() {
  file="$cache/${1##*/}"
  if [ ! -f "$file" ]; then
    curl -fLsS --proto '=https' --retry 3 -o "$file.part" "$1"
    mv "$file.part" "$file"
  fi
  echo "$2  $file" | shasum -a 256 -c -
  tar xf "$file"
}

fetch https://github.com/openssl/openssl/releases/download/openssl-3.6.4/openssl-3.6.4.tar.gz \
  9bffaa1ad1e07b354c21bd3324ec02fa15579f45a7d0494b3e74bc449b7333ef
fetch https://github.com/facebook/zstd/archive/refs/tags/v1.5.7.tar.gz \
  37d7284556b20954e56e1ca85b80226768902e2edabd3b649e9e72c0c9012ee3
fetch https://github.com/tukaani-project/xz/releases/download/v5.8.3/xz-5.8.3.tar.gz \
  3d3a1b973af218114f4f889bbaa2f4c037deaae0c8e815eec381c3d546b974a0
fetch https://github.com/lz4/lz4/archive/refs/tags/v1.10.0.tar.gz \
  537512904744b35e232912055ccf8ec66d768639ff3abe5788d90d792ec5f48b
fetch https://www.libarchive.org/downloads/libarchive-3.8.7.tar.xz \
  d3a8ba457ae25c27c84fd2830a2efdcc5b1d40bf585d4eb0d35f47e99e5d4774

(
  cd openssl-3.6.4
  ./Configure darwin64-arm64-cc no-shared no-tests no-module no-autoload-config --prefix="$prefix"
  make -s -j"$jobs" build_libs
  cp libssl.a libcrypto.a "$prefix/lib/"
  cp -R include/openssl "$prefix/include/"
  cp LICENSE.txt "$prefix/licenses/OpenSSL.txt"
)

make -C zstd-1.5.7/lib -j"$jobs" libzstd.a
cp zstd-1.5.7/lib/libzstd.a "$prefix/lib/"
cp zstd-1.5.7/lib/*.h "$prefix/include/"
cp zstd-1.5.7/LICENSE "$prefix/licenses/Zstandard.txt"
sed -n '1,/^ \*\//p' zstd-1.5.7/lib/dictBuilder/divsufsort.c > "$prefix/licenses/divsufsort.txt"
make -C lz4-1.10.0/lib -j"$jobs" liblz4.a
cp lz4-1.10.0/lib/liblz4.a "$prefix/lib/"
cp lz4-1.10.0/lib/*.h "$prefix/include/"
cp lz4-1.10.0/lib/LICENSE "$prefix/licenses/LZ4.txt"

cmake -S xz-5.8.3 -B xz -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INSTALL_PREFIX="$prefix" -DCMAKE_OSX_DEPLOYMENT_TARGET="$MACOSX_DEPLOYMENT_TARGET" \
  -DBUILD_SHARED_LIBS=OFF -DBUILD_TESTING=OFF -DXZ_NLS=OFF -DXZ_DOC=OFF \
  -DXZ_TOOL_XZ=OFF -DXZ_TOOL_XZDEC=OFF -DXZ_TOOL_LZMADEC=OFF -DXZ_TOOL_LZMAINFO=OFF
cmake --build xz --parallel "$jobs" --target install
cp xz-5.8.3/COPYING.0BSD "$prefix/licenses/liblzma.txt"

(
  cd libarchive-3.8.7
  # Use libarchive's bundled BLAKE2 implementation.
  CPPFLAGS="-I$prefix/include" LDFLAGS="-L$prefix/lib" PKG_CONFIG_LIBDIR="$prefix/lib/pkgconfig" \
    ./configure --prefix="$prefix" --disable-shared --enable-static --without-libb2 \
      --without-xml2 --disable-bsdtar --disable-bsdcat --disable-bsdcpio --disable-bsdunzip
  make -s -j"$jobs" libarchive.la
  cp .libs/libarchive.a "$prefix/lib/"
  cp libarchive/archive.h libarchive/archive_entry.h "$prefix/include/"
  cp COPYING "$prefix/licenses/libarchive.txt"
  sed '/^#include/,$d' libarchive/archive_read_support_filter_compress.c > "$prefix/licenses/compress.txt"
)
