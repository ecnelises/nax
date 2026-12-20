#!/bin/sh
# Run inside the packaging container with only /packages writable on the host.
set -eu
kind=$1
runner=
prefix=/usr
strip=strip
set -- cmake -S /source -B . -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_CXX_COMPILER=clang++ -DNAX_STATIC_GNU_RUNTIME=ON

if [ "$kind" = riscv64 ]; then
  target=riscv64-linux-gnu
  runner=qemu-riscv64
  strip=$(command -v "$target-strip")
  prefix=/work/stage/usr
  arch=riscv64
  lib=/usr/lib/$target
  export CXXFLAGS="-isystem /usr/include/$target"
  export LDFLAGS="-L$lib"
  export PKG_CONFIG_LIBDIR="$lib/pkgconfig"
  set -- "$@" -DCMAKE_SYSTEM_NAME=Linux -DCMAKE_SYSTEM_PROCESSOR=riscv64 \
    -DCMAKE_CXX_COMPILER_TARGET="$target" -DCMAKE_CROSSCOMPILING_EMULATOR="$runner" \
    -DCMAKE_STRIP="$strip" -DOPENSSL_SSL_LIBRARY="$lib/libssl.so" \
    -DOPENSSL_CRYPTO_LIBRARY="$lib/libcrypto.so" -DLibArchive_LIBRARY="$lib/libarchive.so" \
    -Dzstd_DIR="$lib/cmake/zstd"
else
  export CXXFLAGS="-nostdinc++ -isystem /runtime/include -isystem /runtime/include/$(uname -m)-conda-linux-gnu"
  export LDFLAGS="-L/runtime"
fi
"$@"
cmake --build . --parallel 3
case "$kind" in
  riscv64)
    # Run target executables explicitly, without registering binfmt handlers.
    qemu-riscv64 ./nax_tests
    DEB_HOST_ARCH=riscv64 cpack -G DEB -D CPACK_STRIP_FILES=ON -D CPACK_DEBIAN_PACKAGE_ARCHITECTURE=riscv64
    dpkg-deb -x packages/*.deb /work/stage
    ;;
  deb)
    arch=$(dpkg --print-architecture)
    ctest --output-on-failure
    cpack -G DEB -D CPACK_STRIP_FILES=ON
    dpkg -i packages/*.deb
    ;;
  rpm)
    ctest --output-on-failure
    cpack -G RPM
    rpm -qpR packages/*.rpm
    test "$(rpm -qp --queryformat "%{LICENSE}" packages/*.rpm)" = BSD-3-Clause
    rpm -i packages/*.rpm
    ;;
esac

readelf -Wd "$prefix/bin/nax" > dynamic.txt
grep -F "Shared library: [libc.so.6]" dynamic.txt
if grep -E "NEEDED.*(libstdc[+][+]|libgcc_s)[.]" dynamic.txt; then
  echo "Unexpected dynamic GNU runtime dependency" >&2
  exit 1
fi
readelf -WV "$prefix/bin/nax" > versions.txt
glibc=$(grep -oE "GLIBC_[0-9.]+" versions.txt | sort -V | tail -1)
echo "Highest glibc requirement: $glibc"
test -n "$glibc"
ceiling=GLIBC_2.34
if [ "$kind" = riscv64 ]; then ceiling=GLIBC_2.38; fi
test "$(printf "%s\n" "$glibc" "$ceiling" | sort -V | tail -1)" = "$ceiling"
cmp /source/LICENSE "$prefix/share/doc/nax/LICENSE"
test -f "$prefix/share/man/man1/nax.1" || test -f "$prefix/share/man/man1/nax.1.gz"
test -s "$prefix/share/bash-completion/completions/nax"
test -s "$prefix/share/zsh/site-functions/_nax"
test -s "$prefix/share/fish/vendor_completions.d/nax.fish"
echo example > input
$runner "$prefix/bin/nax" --version
$runner "$prefix/bin/nax" c input
$runner "$prefix/bin/nax" verify input.nax
$runner "$prefix/bin/nax" d input.nax -C restored
cmp input restored/input

if [ "$kind" = rpm ]; then
  cp packages/*.rpm /packages/
  exit 0
fi
dpkg-deb -I packages/*.deb
test "$arch" = "$(dpkg-deb -f packages/*.deb Architecture)"
version=$(dpkg-deb -f packages/*.deb Version)
binary=nax-$(echo "$version" | cut -d- -f1)-linux-$arch

# Relink the exact same objects with Debian's static libarchive dependencies.
# The DEB keeps the distro libraries dynamically linked for system updates.
set -- clang++
if [ "$kind" = riscv64 ]; then set -- "$@" --target="$target"; fi
"$@" -static "$LDFLAGS" -o "$binary" CMakeFiles/nax.dir/src/main.cpp.o libnax_modules.a \
  -Wl,--start-group -larchive -lssl -lcrypto -lzstd -lnettle -lacl -lattr \
  -llzma -llz4 -lbz2 -lz -lxml2 -Wl,--end-group -pthread -ldl
"$strip" "$binary"
file "$binary"
readelf -Wdl "$binary" > static.txt
if grep -E 'NEEDED|INTERP' static.txt; then exit 1; fi
$runner "./$binary" t input.nax
dd if=/dev/zero of=large bs=1048576 count=3
echo marker >> large
$runner "./$binary" c -e input large --password fixture -o encrypted
$runner "./$binary" grep encrypted.nax example input --password fixture | grep -Fx 'input:1:example'
$runner "./$binary" peek encrypted.nax large --tail --limit 7 --password fixture | grep -Fx marker
$runner "$prefix/bin/nax" d encrypted.nax --password fixture --no-smart-dir -C decoded
cmp input decoded/input
cmp large decoded/large
if [ "$kind" != riscv64 ]; then
  python3 /source/tests/compatibility.py "./$binary" "$prefix/bin/nax"
  python3 /source/tests/ranges.py "./$binary"
fi
cp packages/*.deb "$binary" /packages/
