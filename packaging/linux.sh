#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
case "${1:-}" in
  deb|rpm) kind=$1 ;;
  *) echo "Usage: $0 deb|rpm" >&2; exit 2 ;;
esac

image="nax-test-$kind"
docker build -t "$image" - < "packaging/$kind.Dockerfile"
mkdir -p build/packages
docker run --rm --network none -v "$PWD:/source:ro" -v "$PWD/build/packages:/packages" \
  -w /work "$image" sh -ec '
    cmake -S /source -B . -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_COMPILER=clang++
    cmake --build . --parallel 3
    ctest --output-on-failure
    case "$1" in
      deb)
        cpack -G DEB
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
