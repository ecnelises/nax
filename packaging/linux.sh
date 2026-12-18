#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
case "${1:-}" in
  deb|rpm) kind=$1 ;;
  *) echo "Usage: $0 deb|rpm" >&2; exit 2 ;;
esac

image="nax-test-$kind"
docker build --target "$kind" -t "$image" - < packaging/linux.Dockerfile
mkdir -p build/packages
docker run --rm --network none -v "$PWD:/source:ro" -v "$PWD/build/packages:/packages" \
  -w /work "$image" sh -ec '
    export CXXFLAGS="-nostdinc++ -isystem /runtime/include -isystem /runtime/include/$(uname -m)-conda-linux-gnu"
    export LDFLAGS="-L/runtime"
    cmake -S /source -B . -G Ninja -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_CXX_COMPILER=clang++ -DNAX_STATIC_GNU_RUNTIME=ON
    cmake --build . --parallel 3
    ctest --output-on-failure
    case "$1" in
      deb)
        cpack -G DEB -D CPACK_STRIP_FILES=ON
        dpkg-deb -I packages/*.deb
        dpkg -i packages/*.deb
        ;;
      rpm)
        cpack -G RPM
        rpm -qpR packages/*.rpm
        test "$(rpm -qp --queryformat "%{LICENSE}" packages/*.rpm)" = BSD-3-Clause
        rpm -i packages/*.rpm
        ;;
    esac
    readelf -Wd /usr/bin/nax > dynamic.txt
    grep -F "Shared library: [libc.so.6]" dynamic.txt
    if grep -E "NEEDED.*(libstdc[+][+]|libgcc_s)[.]" dynamic.txt; then
      echo "Unexpected dynamic GNU runtime dependency" >&2
      exit 1
    fi
    readelf -WV /usr/bin/nax > versions.txt
    glibc=$(grep -oE "GLIBC_[0-9.]+" versions.txt | sort -V | tail -1)
    echo "Highest glibc requirement: $glibc"
    test -n "$glibc"
    test "$(printf "%s\n" "$glibc" GLIBC_2.34 | sort -V | tail -1)" = GLIBC_2.34
    cmp /source/LICENSE /usr/share/doc/nax/LICENSE
    /usr/bin/nax --version
    test -f /usr/share/man/man1/nax.1 || test -f /usr/share/man/man1/nax.1.gz
    test -s /usr/share/bash-completion/completions/nax
    test -s /usr/share/zsh/site-functions/_nax
    test -s /usr/share/fish/vendor_completions.d/nax.fish
    echo example > input
    nax c input
    nax verify input.nax
    nax d input.nax -C restored
    cmp input restored/input
    cp -v packages/*."$1" /packages/
  ' sh "$kind"
