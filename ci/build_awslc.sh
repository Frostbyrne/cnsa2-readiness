#!/usr/bin/env bash
# Build AWS-LC (static libcrypto) from a release tag, install to a prefix, delete the source/build
# trees, then build drivers/awslc/driver statically linked against it.
#
#   ci/build_awslc.sh [VERSION_TAG] [PREFIX]
#   e.g. ci/build_awslc.sh v5.16.0 /tmp/awslc-inst
#   (VERSION_TAG defaults to the latest GitHub release)
# Run the tests afterwards with:
#   python3 harness/run.py --lib awslc --cmd drivers/awslc/driver
set -euo pipefail
ver="${1:-$(gh api repos/aws/aws-lc/releases/latest --jq '.tag_name')}"
prefix="${2:-/tmp/awslc-inst}"
jobs="${JOBS:-1}"
root="$(cd "$(dirname "$0")/.." && pwd)"
src="$prefix-src"
bld="$prefix-bld"

if [ ! -d "$src" ]; then
  mkdir -p "$src"
  curl -fsSL -o "$src.tgz" "https://github.com/aws/aws-lc/archive/refs/tags/$ver.tar.gz"
  tar xzf "$src.tgz" -C "$src" --strip-components=1
  rm -f "$src.tgz"
fi
# crypto only (no libssl, no tools, no tests); generated sources are checked in, so Go/Perl are not needed
nice -n 19 cmake -S "$src" -B "$bld" -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$prefix" \
  -DBUILD_SHARED_LIBS=OFF -DBUILD_TESTING=OFF -DBUILD_TOOL=OFF -DBUILD_LIBSSL=OFF -DDISABLE_GO=ON -DDISABLE_PERL=ON >/dev/null
nice -n 19 ninja -C "$bld" -j"$jobs" crypto >/dev/null
mkdir -p "$prefix/lib"
rm -rf "$prefix/include"
cp "$bld/crypto/libcrypto.a" "$prefix/lib/"
cp -r "$src/include" "$prefix/include"
echo "$ver" > "$prefix/VERSION"
rm -rf "$src" "$bld"
# only installed public headers (include/openssl/*.h, incl. include/openssl/experimental/) are used
nice -n 19 cc -O1 -c -o "$prefix/driver.o" "$root/drivers/awslc/driver.c" -I"$prefix/include" -DAWSLC_TAG="\"$ver\""
nice -n 19 c++ -o "$root/drivers/awslc/driver" "$prefix/driver.o" "$prefix/lib/libcrypto.a" -lpthread
rm -f "$prefix/driver.o"
echo "built AWS-LC $ver -> $prefix; driver -> drivers/awslc/driver"
