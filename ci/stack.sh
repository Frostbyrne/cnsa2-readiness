#!/usr/bin/env bash
# Build one stack at a pinned version and run the PUBLIC (positive-case) conformance tests.
set -euo pipefail
stack="$1"; root="$(pwd)"; nproc=$(nproc)
run() { python3 harness/run.py --public --lib "$1" --cmd "$2"; }
case "$stack" in
  openssl-*)
    v="${stack#openssl-}"; extra=""
    case "$v" in *+lms) v="${v%+lms}"; extra="enable-lms" ;; esac
    curl -fsSL -o /tmp/ossl.tgz "https://github.com/openssl/openssl/releases/download/openssl-$v/openssl-$v.tar.gz"
    mkdir -p /tmp/ossl && tar xzf /tmp/ossl.tgz -C /tmp/ossl --strip-components=1
    (cd /tmp/ossl && ./Configure --prefix=/tmp/ossl-inst --libdir=lib no-docs no-tests $extra >/dev/null && make -j"$nproc" >/dev/null && make install_sw >/dev/null)
    cc -O1 -o drivers/openssl/driver drivers/openssl/driver.c -I/tmp/ossl-inst/include -L/tmp/ossl-inst/lib -lcrypto
    LD_LIBRARY_PATH=/tmp/ossl-inst/lib run "$stack" drivers/openssl/driver
    (cd probes/goclient && go build -o goclient .)
    OPENSSL_CONF=/tmp/ossl/apps/openssl.cnf LD_LIBRARY_PATH=/tmp/ossl-inst/lib python3 probes/protocols.py --openssl /tmp/ossl-inst/bin/openssl --go-client probes/goclient/goclient --tag "$stack" --out "results/protocols-$stack.json" ;;
  openssh-*)
    v="${stack#openssh-}"   # e.g. 10_6_P2
    curl -fsSL -o /tmp/ossh.tgz "https://github.com/openssh/openssh-portable/archive/refs/tags/V_$v.tar.gz"
    mkdir -p /tmp/ossh && tar xzf /tmp/ossh.tgz -C /tmp/ossh --strip-components=1
    (cd /tmp/ossh && autoreconf -fi >/dev/null 2>&1 && ./configure --prefix=/tmp/ossh-inst >/dev/null && make -j"$nproc" ssh >/dev/null)
    python3 probes/protocols.py --ssh-only --ssh /tmp/ossh/ssh --tag "$stack" --out "results/protocols-$stack.json" ;;
  go-stable)
    (cd drivers/go && go build -o driver .) && run go-stdlib drivers/go/driver ;;
  rustcrypto)
    (cd drivers/rustcrypto && cargo build --release --locked -q && ln -sf target/release/$(sed -n 's/^name *= *"\(.*\)"/\1/p' Cargo.toml | head -1) driver)
    run rustcrypto drivers/rustcrypto/driver ;;
  pyca)
    python3 -m pip install -q --upgrade cryptography && run pyca drivers/pyca/driver ;;
  dotnet)
    (cd drivers/dotnet && dotnet publish -c Release -o out -nologo -v q) && run dotnet drivers/dotnet/driver ;;
  wolfssl-*)
    v="${stack#wolfssl-}"
    JOBS="$nproc" bash ci/build_wolfssl.sh "v$v-stable" /tmp/wolfssl-inst
    LD_LIBRARY_PATH=/tmp/wolfssl-inst/lib run "$stack" drivers/wolfssl/driver ;;
  boringssl-*)
    JOBS="$nproc" bash ci/build_boringssl.sh "${stack#boringssl-}" /tmp/boringssl-build && run boringssl drivers/boringssl/driver ;;
  awslc-*)
    JOBS="$nproc" bash ci/build_awslc.sh "v${stack#awslc-}" /tmp/awslc-inst && LD_LIBRARY_PATH=/tmp/awslc-inst/lib run "$stack" drivers/awslc/driver ;;
  *) echo "unknown stack $stack"; exit 1 ;;
esac
