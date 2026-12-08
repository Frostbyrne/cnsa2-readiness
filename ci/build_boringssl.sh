#!/usr/bin/env bash
# Build BoringSSL's libcrypto (static) at a given commit (BoringSSL has no releases), copy the static
# library + public headers into PREFIX, delete the source/build trees, then build drivers/boringssl/driver
# statically linked against it.
#
#   ci/build_boringssl.sh [COMMIT] [PREFIX]
#   e.g. ci/build_boringssl.sh 8db510aeb711a9bf5ba2fe467dbb2fcf0a6f24ca /tmp/boringssl-build
#   (COMMIT defaults to the current tip of main)
# Run the tests afterwards with:
#   python3 harness/run.py --lib boringssl --cmd drivers/boringssl/driver
set -euo pipefail
repo="https://github.com/google/boringssl"   # mirror of https://boringssl.googlesource.com/boringssl
commit="${1:-$(git ls-remote "$repo" refs/heads/main | cut -f1)}"
prefix="${2:-/tmp/boringssl-build}"
jobs="${JOBS:-1}"
root="$(cd "$(dirname "$0")/.." && pwd)"
src="$prefix/src"
bld="$prefix/build"

mkdir -p "$src"
(
  cd "$src"
  [ -d .git ] || git init -q
  git fetch -q --depth 1 "$repo" "$commit"
  git checkout -q FETCH_HEAD
)
commit="$(git -C "$src" rev-parse HEAD)"
# only the crypto target is needed (no Go/Perl needed for it: generated sources are checked in)
nice -n 19 cmake -S "$src" -B "$bld" -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF >/dev/null
nice -n 19 ninja -C "$bld" -j"$jobs" crypto >/dev/null
mkdir -p "$prefix/lib"
rm -rf "$prefix/include"
cp "$bld/libcrypto.a" "$prefix/lib/"
cp -r "$src/include" "$prefix/include"
echo "$commit" > "$prefix/COMMIT"
rm -rf "$src" "$bld"
# only installed public headers (include/openssl/*.h) are used
# (libcrypto is partly C++, so link with the C++ driver)
nice -n 19 cc -O1 -c -o "$prefix/driver.o" "$root/drivers/boringssl/driver.c" \
  -I"$prefix/include" -DBORINGSSL_COMMIT="\"$commit\""
nice -n 19 c++ -o "$root/drivers/boringssl/driver" "$prefix/driver.o" "$prefix/lib/libcrypto.a" -lpthread
rm -f "$prefix/driver.o"
echo "built BoringSSL $commit -> $prefix; driver -> drivers/boringssl/driver"
