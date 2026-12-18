FROM fedora:43
RUN dnf install -y cmake ninja-build clang clang-tools-extra gcc-c++ openssl-devel libarchive-devel libzstd-devel rpm-build tar gzip bzip2
