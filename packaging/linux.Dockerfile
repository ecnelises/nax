# Keep the C++ headers and static archives together, independent of the host glibc.
FROM mambaorg/micromamba:2.3.3 AS runtime
USER root
RUN case "$(uname -m)" in aarch64) arch=aarch64 ;; x86_64) arch=64 ;; *) exit 1 ;; esac && \
    micromamba create -y -p /opt/gnu -c conda-forge \
      "libstdcxx-devel_linux-$arch=14.4.0" "libgcc-devel_linux-$arch=14.4.0" && \
    cd /opt/gnu/lib/gcc/*/14.4.0 && mkdir /runtime && \
    cp -r include/c++ /runtime/include && \
    cp -L libstdc++.a libgcc.a libgcc_eh.a /runtime/

FROM debian:trixie AS deb
RUN apt-get update && apt-get install -y --no-install-recommends cmake ninja-build clang clang-tools g++ libssl-dev libarchive-dev libzstd-dev dpkg-dev gzip bzip2 mandoc
RUN apt-get update && apt-get install -y --no-install-recommends file python3 openssl
COPY --from=runtime /runtime /runtime

FROM fedora:43 AS rpm
RUN dnf install -y cmake ninja-build clang clang-tools-extra gcc-c++ openssl-devel libarchive-devel libzstd-devel rpm-build tar gzip bzip2
COPY --from=runtime /runtime /runtime

FROM debian:trixie AS riscv64
RUN dpkg --add-architecture riscv64 && apt-get update && \
    apt-get install -y --no-install-recommends cmake ninja-build clang clang-tools \
      g++-riscv64-linux-gnu qemu-user dpkg-dev file \
      libssl-dev:riscv64 libarchive-dev:riscv64 libzstd-dev:riscv64
