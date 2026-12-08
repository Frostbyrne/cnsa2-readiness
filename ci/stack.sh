#!/usr/bin/env bash
# Build one stack at a pinned version and run the PUBLIC (positive-case) conformance tests.
set -euo pipefail
stack="$1"; root="$(pwd)"; nproc=$(nproc)
run() { python3 harness/run.py --public --lib "$1" --cmd "$2"; }
case "$stack" in
  openssl-*)
    v="${stack#openssl-}"
    curl -fsSL -o /tmp/ossl.tgz "https://github.com/openssl/openssl/releases/download/openssl-$v/openssl-$v.tar.gz"
    mkdir -p /tmp/ossl && tar xzf /tmp/ossl.tgz -C /tmp/ossl --strip-components=1
    (cd /tmp/ossl && ./Configure --prefix=/tmp/ossl-inst --libdir=lib no-docs no-tests >/dev/null && make -j"$nproc" >/dev/null && make install_sw >/dev/null)
    cc -O1 -o drivers/openssl/driver drivers/openssl/driver.c -I/tmp/ossl-inst/include -L/tmp/ossl-inst/lib -lcrypto
    LD_LIBRARY_PATH=/tmp/ossl-inst/lib run "$stack" drivers/openssl/driver ;;
  go-stable)
    (cd drivers/go && go build -o driver .) && run go-stdlib drivers/go/driver ;;
  rustcrypto)
    (cd drivers/rustcrypto && cargo build --release --locked -q && ln -sf target/release/$(sed -n 's/^name *= *"\(.*\)"/\1/p' Cargo.toml | head -1) driver)
    run rustcrypto drivers/rustcrypto/driver ;;
  pyca)
    python3 -m pip install -q --upgrade cryptography && run pyca drivers/pyca/driver ;;
  dotnet)
    (cd drivers/dotnet && dotnet publish -c Release -o out -nologo -v q) && run dotnet drivers/dotnet/driver ;;
  *) echo "unknown stack $stack"; exit 1 ;;
esac
