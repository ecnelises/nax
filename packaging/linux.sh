#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
case "${1:-}" in
  deb|rpm|riscv64) kind=$1 ;;
  *) echo "Usage: $0 deb|rpm|riscv64" >&2; exit 2 ;;
esac

image="nax-test-$kind"
docker build --target "$kind" -t "$image" - < packaging/linux.Dockerfile
mkdir -p build/packages
docker run --rm --network none -v "$PWD:/source:ro" -v "$PWD/build/packages:/packages" \
  -w /work "$image" sh /source/packaging/linux-build.sh "$kind"
