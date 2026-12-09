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
  bouncycastle-*)
    # Bouncy Castle lightweight API (drivers/java, provider flag BC) on a Temurin JDK 25 (Adoptium latest 25 GA).
    v="${stack#bouncycastle-}"; mkdir -p /tmp/bc /tmp/jdk25 /tmp/jout
    curl -fsSL -o "/tmp/bc/bcprov-jdk18on-$v.jar" "https://repo1.maven.org/maven2/org/bouncycastle/bcprov-jdk18on/$v/bcprov-jdk18on-$v.jar"
    echo "$(curl -fsSL "https://repo1.maven.org/maven2/org/bouncycastle/bcprov-jdk18on/$v/bcprov-jdk18on-$v.jar.sha1" | cut -c1-40)  /tmp/bc/bcprov-jdk18on-$v.jar" | sha1sum -c -
    curl -fsSL -o /tmp/jdk25.tgz "https://api.adoptium.net/v3/binary/latest/25/ga/linux/x64/jdk/hotspot/normal/eclipse" && tar xzf /tmp/jdk25.tgz -C /tmp/jdk25 --strip-components=1
    /tmp/jdk25/bin/javac -nowarn -cp "/tmp/bc/bcprov-jdk18on-$v.jar" -d /tmp/jout drivers/java/Driver.java
    JAVA_HOME=/tmp/jdk25 BCPROV_JAR="/tmp/bc/bcprov-jdk18on-$v.jar" JAVA_DRIVER_CLASSES=/tmp/jout run "$stack" "drivers/java/driver BC" ;;
  jdk-*)
    # JDK's own providers (SunJCE ML-KEM, SUN ML-DSA + HSS/LMS) through the JCA API only; jdk-<feature>, e.g. jdk-25.
    f="${stack#jdk-}"; mkdir -p "/tmp/jdk$f" /tmp/jout-sun
    curl -fsSL -o "/tmp/jdk$f.tgz" "https://api.adoptium.net/v3/binary/latest/$f/ga/linux/x64/jdk/hotspot/normal/eclipse" && tar xzf "/tmp/jdk$f.tgz" -C "/tmp/jdk$f" --strip-components=1
    # BC classes are referenced only by the BC code path; compile against bcprov, run SUN without it
    curl -fsSL -o /tmp/bcprov.jar "https://repo1.maven.org/maven2/org/bouncycastle/bcprov-jdk18on/1.87/bcprov-jdk18on-1.87.jar"
    "/tmp/jdk$f/bin/javac" -nowarn -cp /tmp/bcprov.jar -d /tmp/jout-sun drivers/java/Driver.java
    JAVA_HOME="/tmp/jdk$f" JAVA_DRIVER_CLASSES=/tmp/jout-sun run "$stack" "drivers/java/driver SUN" ;;
  node-*)
    # node:crypto driver and the WebCrypto driver on one Node.js release, e.g. node-26.14.0
    v="${stack#node-}"; mkdir -p "/tmp/node-$v"
    curl -fsSL "https://nodejs.org/dist/v$v/node-v$v-linux-x64.tar.xz" | tar xJf - -C "/tmp/node-$v" --strip-components=1
    run "$stack" "/tmp/node-$v/bin/node drivers/node/driver.mjs"
    run "$stack-webcrypto" "/tmp/node-$v/bin/node --no-warnings drivers/webcrypto/driver.mjs" ;;
  deno-*)
    # Deno WebCrypto ML-KEM / ML-DSA, e.g. deno-2.9.8
    v="${stack#deno-}"; mkdir -p "/tmp/deno-$v"
    curl -fsSL -o /tmp/deno.zip "https://github.com/denoland/deno/releases/download/v$v/deno-x86_64-unknown-linux-gnu.zip" && unzip -oq /tmp/deno.zip -d "/tmp/deno-$v"
    DENO_DIR=/tmp/deno-cache DENO_NO_UPDATE_CHECK=1 run "$stack" "/tmp/deno-$v/deno run --quiet --no-prompt drivers/webcrypto/driver.mjs" ;;
  runtimes-probe)
    # TLS 1.3 group probes (probes/runtimes.py) against openssl s_server: Node, Deno, Python ssl, Java JSSE, NSS tstclnt.
    ossl_v="${OSSL_V:-3.6.5}"; node_vs="${NODE_VS:-24.23.0 26.14.0}"; deno_v="${DENO_V:-2.9.8}"; jdks="${JDKS:-25 27}"
    nss_v="${NSS_V:-3.135}"; nspr_v="${NSPR_V:-4.41}"
    curl -fsSL -o /tmp/ossl.tgz "https://github.com/openssl/openssl/releases/download/openssl-$ossl_v/openssl-$ossl_v.tar.gz"
    mkdir -p /tmp/ossl && tar xzf /tmp/ossl.tgz -C /tmp/ossl --strip-components=1
    (cd /tmp/ossl && ./Configure --prefix=/tmp/ossl-inst --libdir=lib no-docs no-tests >/dev/null && make -j"$nproc" >/dev/null && make install_sw >/dev/null)
    clients=()
    for v in $node_vs; do
      mkdir -p "/tmp/node-$v" && curl -fsSL "https://nodejs.org/dist/v$v/node-v$v-linux-x64.tar.xz" | tar xJf - -C "/tmp/node-$v" --strip-components=1
      clients+=(--client "node:node-$v:/tmp/node-$v/bin/node")
    done
    mkdir -p "/tmp/deno-$deno_v" && curl -fsSL -o /tmp/deno.zip "https://github.com/denoland/deno/releases/download/v$deno_v/deno-x86_64-unknown-linux-gnu.zip" && unzip -oq /tmp/deno.zip -d "/tmp/deno-$deno_v"
    clients+=(--client "deno:deno-$deno_v:/tmp/deno-$deno_v/deno" --client "deno-node:deno-$deno_v-node-tls:/tmp/deno-$deno_v/deno")
    for f in $jdks; do
      mkdir -p "/tmp/jdk$f" && curl -fsSL "https://api.adoptium.net/v3/binary/latest/$f/ga/linux/x64/jdk/hotspot/normal/eclipse" | tar xzf - -C "/tmp/jdk$f" --strip-components=1
      clients+=(--client "java:jdk-$("/tmp/jdk$f/bin/java" -XshowSettings:properties -version 2>&1 | sed -n 's/^ *java.version = //p'):/tmp/jdk$f")
    done
    curl -fsSL -o /tmp/nss.tgz "https://ftp.mozilla.org/pub/security/nss/releases/NSS_${nss_v//./_}_RTM/src/nss-$nss_v-with-nspr-$nspr_v.tar.gz"
    mkdir -p /tmp/nss-src && tar xzf /tmp/nss.tgz -C /tmp/nss-src --strip-components=1
    (cd /tmp/nss-src/nss && make nss_build_all USE_64=1 BUILD_OPT=1 NSS_DISABLE_GTESTS=1 >/tmp/nss-build.log 2>&1) || { tail -40 /tmp/nss-build.log; exit 1; }
    clients+=(--client "nss:nss-$nss_v:$(ls -d /tmp/nss-src/dist/Linux*/bin)")
    # Python's ssl module, loading the OpenSSL $ossl_v libssl built above (same soname as the system libssl.so.3)
    pyv="$(LD_LIBRARY_PATH=/tmp/ossl-inst/lib python3 -c 'import sys;print(sys.version.split()[0])')"
    clients+=(--client "python:python-$pyv:$(command -v python3)")
    OPENSSL_CONF=/tmp/ossl/apps/openssl.cnf DENO_DIR=/tmp/deno-cache DENO_NO_UPDATE_CHECK=1 LD_LIBRARY_PATH=/tmp/ossl-inst/lib \
      python3 probes/runtimes.py --openssl /tmp/ossl-inst/bin/openssl --out-dir results "${clients[@]}" ;;
  *) echo "unknown stack $stack"; exit 1 ;;
esac
