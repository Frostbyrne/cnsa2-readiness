#!/usr/bin/env bash
# Build wolfSSL (wolfCrypt) from a release tag with ML-KEM, ML-DSA, LMS (incl. SHA-256/192) and XMSS,
# install to a prefix, then build drivers/wolfssl/driver against it.
#
#   ci/build_wolfssl.sh [VERSION_TAG] [PREFIX]
#   e.g. ci/build_wolfssl.sh v5.9.4-stable /tmp/wolfssl-inst
# Run the tests afterwards with:
#   LD_LIBRARY_PATH=$PREFIX/lib python3 harness/run.py --lib wolfssl --cmd drivers/wolfssl/driver
set -euo pipefail
ver="${1:-$(gh api repos/wolfSSL/wolfssl/releases --jq '.[0].tag_name')}"
prefix="${2:-/tmp/wolfssl-inst}"
jobs="${JOBS:-1}"
root="$(cd "$(dirname "$0")/.." && pwd)"
src="/tmp/wolfssl-src-$ver"

# configure flags (also embedded into the driver's __meta__ line):
#   --enable-mlkem               ML-KEM-512/768/1024 (FIPS 203), incl. MakeKeyWithRandom / EncapsulateWithRandom
#   --enable-mldsa=yes,no-ctx    ML-DSA-44/65/87 (FIPS 204); "no-ctx" additionally exposes the legacy
#                                context-free wc_MlDsaKey_SignWithSeed / wc_MlDsaKey_Verify, which compute
#                                mu = H(tr||M) directly = ML-DSA.Sign_internal / Verify_internal on M'
#   --enable-lms=yes,sha256-192  LMS/HSS (SP 800-208) incl. the SHA-256/192 (M24/N24) parameter sets
#   --enable-xmss                XMSS/XMSS^MT (not exercised by the protocol)
#   --enable-sha3 --enable-shake128 --enable-shake256   needed for HashML-DSA SHA3/SHAKE pre-hash
#   --disable-jobserver          stop wolfSSL from forcing make -j$(nproc) (shared box: 1 CPU)
CFG="--enable-mlkem --enable-mldsa=yes,no-ctx --enable-lms=yes,sha256-192 --enable-xmss --enable-sha3 --enable-shake128 --enable-shake256 --disable-examples --disable-crypttests --disable-benchmark --disable-jobserver"

if [ ! -d "$src" ]; then
  mkdir -p "$src"
  curl -fsSL -o "$src.tgz" "https://github.com/wolfSSL/wolfssl/archive/refs/tags/$ver.tar.gz"
  tar xzf "$src.tgz" -C "$src" --strip-components=1
fi
(
  cd "$src"
  [ -x configure ] || nice -n 19 ./autogen.sh >/dev/null
  # shellcheck disable=SC2086
  nice -n 19 ./configure --prefix="$prefix" $CFG >/dev/null
  nice -n 19 make -j"$jobs" >/dev/null
  nice -n 19 make install >/dev/null
)
nice -n 19 cc -O1 -o "$root/drivers/wolfssl/driver" "$root/drivers/wolfssl/driver.c" \
  -I"$prefix/include" -L"$prefix/lib" -Wl,-rpath,"$prefix/lib" -lwolfssl \
  -DWOLFSSL_CFG_SUMMARY="\"$ver: $CFG\""
echo "built wolfSSL $ver -> $prefix; driver -> drivers/wolfssl/driver"
