FROM debian:trixie
RUN apt-get update && apt-get install -y --no-install-recommends cmake ninja-build clang clang-tools g++ libssl-dev libarchive-dev libzstd-dev dpkg-dev gzip bzip2 mandoc
RUN apt-get update && apt-get install -y --no-install-recommends file python3
