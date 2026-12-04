ARG LIBPQ_DEBIAN_VERSION=17.12-0+deb13u1
ARG JANSSON_DEBIAN_VERSION=2.14-2+b3
FROM python:3.12.16-slim-trixie@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b AS debian-refresh-inputs
WORKDIR /opt/pamolive-refresh
COPY qualification/debian_138_refresh/Dockerfile qualification/debian_138_refresh/apt.conf qualification/debian_138_refresh/debian.list qualification/debian_138_refresh/smoke.c qualification/debian_138_refresh/test_refresh.py qualification/debian_138_refresh/verify_refresh.py qualification/debian_138_refresh/source-checksums.sha256 ./
RUN test "$(dpkg --print-architecture)" = amd64 && test -s /usr/share/keyrings/debian-archive-keyring.gpg \
  && sha256sum --check --strict source-checksums.sha256 \
  && mkdir -m 0755 /opt/pamolive-apt-cache /opt/pamolive-apt-lists \
  && python -I -B -S verify_refresh.py acquire

FROM debian-refresh-inputs AS debian-refresh-verified
RUN --network=none python -I -B -S verify_refresh.py qualify

FROM python:3.12.16-slim-trixie@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b AS debian-runtime-config
COPY --from=debian-refresh-verified /opt/pamolive-refresh/debian.list /etc/apt/pamolive-debian.list
COPY --from=debian-refresh-verified /opt/pamolive-refresh/debian-138-refresh.json /usr/share/pamolive/debian-refresh/debian-138-refresh.json
COPY --from=debian-refresh-verified /opt/pamolive-refresh/verify_refresh.py /app/qualification/debian_138_refresh/verify_refresh.py
COPY deploy/debian_refresh_inventory.py deploy/krb5_trixie_materials.py deploy/native_package_materials.py /app/deploy/
# Keep Debian release, updates and security authenticated across product builds.
# The version preference does not authorize a downgrade.
RUN printf '%s\n' 'deb [arch=amd64 signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] https://deb.debian.org/debian trixie-updates main' >> /etc/apt/pamolive-debian.list \
  && printf '%s\n' 'Dir::Etc::sourcelist "/etc/apt/pamolive-debian.list";' 'Dir::Etc::sourceparts "-";' \
    'Acquire::AllowInsecureRepositories "false";' 'Acquire::AllowDowngradeToInsecureRepositories "false";' \
    'Acquire::Check-Valid-Until "true";' 'Acquire::By-Hash "true";' \
    'Acquire::https::Verify-Peer "true";' 'Acquire::https::Verify-Host "true";' \
    'Acquire::https::AllowRedirect "false";' 'Acquire::https::Timeout "30";' 'Acquire::Retries "1";' \
    'APT::Get::AllowUnauthenticated "false";' 'APT::Update::Error-Mode "any";' > /etc/apt/apt.conf.d/99pamolive-debian \
  && printf '%s\n' \
    'Package: libc6 libc-bin libc6-dev libc-dev-bin' 'Pin: version 2.41-12+deb13u5' 'Pin-Priority: 999' > /etc/apt/preferences.d/pamolive-debian

FROM debian-runtime-config AS debian-runtime
RUN --mount=from=debian-refresh-inputs,source=/opt/pamolive-apt-cache,target=/tmp/debian-refresh-archives,ro \
  printf '%s\n' 'Package: libkrb5-3 libk5crypto3 libkrb5support0 libgssapi-krb5-2 libkrb5-dev krb5-multidev libgssrpc4t64 libkadm5clnt-mit12 libkadm5srv-mit12 libkdb5-10t64' \
    'Pin: version 1.21.3-5+deb13u2' 'Pin-Priority: 999' > /etc/apt/preferences.d/pamolive-kerberos-debian \
  && archives=/tmp/debian-refresh-archives && apt-get update \
  && apt-get install -y --no-install-recommends --no-remove --reinstall \
    "$archives/libc6_2.41-12+deb13u5_amd64.deb" "$archives/libc-bin_2.41-12+deb13u5_amd64.deb" \
    "$archives/libkrb5-3_1.21.3-5+deb13u2_amd64.deb" "$archives/libk5crypto3_1.21.3-5+deb13u2_amd64.deb" \
    "$archives/libkrb5support0_1.21.3-5+deb13u2_amd64.deb" "$archives/libgssapi-krb5-2_1.21.3-5+deb13u2_amd64.deb" \
  && rm -rf /var/lib/apt/lists/*
RUN --network=none cd /app && python -B -m deploy.debian_refresh_inventory --root / --output /tmp/debian-refresh-base.json && rm /tmp/debian-refresh-base.json

FROM python:3.12.16-slim-trixie@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b AS debian-rebuild-base
RUN test "$(dpkg --print-architecture)" = amd64 \
 && test -s /usr/share/keyrings/debian-archive-keyring.gpg

FROM debian-rebuild-base AS krb5-trixie-package
COPY --chmod=0444 deploy/krb5-trixie-backport/materials.sh deploy/krb5-trixie-backport/source.sha256 deploy/krb5-trixie-backport/test-patch.sha256 deploy/krb5-test-keyring-seccomp.patch /opt/krb5-inputs/
RUN chmod 0755 /opt/krb5-inputs \
 && printf '%s\n' 'deb-src [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] https://security.debian.org/debian-security trixie-security main' > /etc/apt/sources.list.d/pamolive-krb5-source.list \
 && apt-get -o APT::Update::Error-Mode=any update \
 && apt-get install -y --no-install-recommends --no-remove build-essential fakeroot quilt keyutils curl ca-certificates \
 && apt-get build-dep -y --arch-only --no-install-recommends 'krb5=1.21.3-5+deb13u2' \
 && install -d -m 0755 -o _apt /work
WORKDIR /work
RUN sh /opt/krb5-inputs/materials.sh acquire \
 && chown -R 65534:65534 /work \
 && rm -rf /var/lib/apt/lists/*
ENV HOME=/work
USER 65534:65534
RUN --network=none sh /opt/krb5-inputs/materials.sh build

FROM debian-runtime-config AS debian-runtime-kerberos
RUN --network=none install -d -m 0755 /app/deploy/krb5-trixie-backport /usr/share/pamolive/krb5-trixie
COPY --chmod=0444 deploy/krb5-trixie-backport/qualification.json /app/deploy/krb5-trixie-backport/qualification.json
COPY --chmod=0444 deploy/krb5-trixie-backport/qualification.json /usr/share/pamolive/krb5-trixie/qualification.json
RUN --mount=from=debian-refresh-inputs,source=/opt/pamolive-apt-cache,target=/tmp/debian-refresh-archives,ro \
  --mount=from=krb5-trixie-package,source=/work,target=/tmp/krb5-packages,ro \
  set -eu; \
  archives=/tmp/debian-refresh-archives; krb=/tmp/krb5-packages; version='1.21.3-5+deb13u2+pamolive1'; \
  PYTHONPATH=/app python -B -S -P -m deploy.krb5_trixie_materials --directory "$krb"; \
  packages='libkrb5-3 libk5crypto3 libkrb5support0 libgssapi-krb5-2 libkrb5-dev krb5-multidev libgssrpc4t64 libkadm5clnt-mit12 libkadm5srv-mit12 libkdb5-10t64'; \
  printf '%s\n' "Package: $packages" "Pin: version $version" 'Pin-Priority: 999' '' \
    "Package: $packages" 'Pin: version *' 'Pin-Priority: -1' > /etc/apt/preferences.d/00pamolive-kerberos-backport; \
  apt-get update; \
  apt-get install -y --no-install-recommends --no-remove --reinstall \
    "$archives/libc6_2.41-12+deb13u5_amd64.deb" "$archives/libc-bin_2.41-12+deb13u5_amd64.deb" \
    "$krb/libkrb5-3_${version}_amd64.deb" "$krb/libk5crypto3_${version}_amd64.deb" \
    "$krb/libkrb5support0_${version}_amd64.deb" "$krb/libgssapi-krb5-2_${version}_amd64.deb"; \
  rm -rf /var/lib/apt/lists/*
RUN --network=none cd /app && python -B -m deploy.debian_refresh_inventory --kerberos-backport --root / --output /tmp/debian-refresh-base.json && rm /tmp/debian-refresh-base.json

FROM python:3.12.16-slim-trixie@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b AS openssl-release-materials
COPY --chmod=0444 qualification/openssl_trixie_release/qualification.py qualification/openssl_trixie_release/materials.lock /opt/qualification/
RUN test "$(dpkg --print-architecture)" = amd64 \
    && install -d -m 0755 /materials \
    && python -I -B /opt/qualification/qualification.py acquire

FROM python:3.12.16-slim-trixie@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b AS openssl-release-stock
COPY --from=openssl-release-materials /opt/qualification/ /opt/qualification/
COPY --chmod=0444 qualification/openssl_trixie_backport/check.py /opt/qualification/
COPY --chmod=0444 deploy/krb5-remediation/abi_data.py deploy/krb5-remediation/bounded_io.py deploy/krb5-remediation/common.py deploy/krb5-remediation/legacy_inventory.py deploy/krb5-remediation/source_model.py /opt/qualification/
ENV DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8
RUN --network=none --mount=from=openssl-release-materials,source=/materials,target=/materials,ro \
    python -I -B /opt/qualification/qualification.py install-stock \
    && install -d -m 0755 -o 65534 -g 65534 /work /evidence \
    && test -z "$(dpkg --audit)"
USER 65534:65534
RUN --network=none python -I -B /opt/qualification/qualification.py observe-stock

FROM openssl-release-stock AS openssl-trixie-package
ENV HOME=/work DEB_BUILD_OPTIONS=parallel=2 QUILT_PATCHES=debian/patches QUILT_PATCH_OPTS=--fuzz=0
RUN --network=none --mount=from=openssl-release-materials,source=/materials,target=/materials,ro \
    python -I -B /opt/qualification/qualification.py build

FROM debian-rebuild-base AS gcc-consumer-materials
COPY --chmod=0444 deploy/gcc-consumer-rebuild/materials.py deploy/gcc-consumer-rebuild/materials.lock /opt/gcc-consumer-inputs/
RUN python -I -B /opt/gcc-consumer-inputs/materials.py acquire /gcc-materials

FROM openssl-release-stock AS gcc-consumer-build-base
USER root
ENV PYTHONPATH=/app
COPY --chmod=0444 deploy/native_package_materials.py deploy/openssl_trixie_materials.py /app/deploy/
COPY --chmod=0444 deploy/openssl-trixie-backport/qualification-release.json /app/deploy/openssl-trixie-backport/
COPY --chmod=0444 deploy/gcc-consumer-rebuild/build.py deploy/gcc-consumer-rebuild/materials.py deploy/gcc-consumer-rebuild/materials.lock /app/deploy/gcc-consumer-rebuild/
# Keep the root-owned inputs read-only and make their directories traversable by the builders.
RUN --network=none chmod 0755 /app /app/deploy /app/deploy/openssl-trixie-backport /app/deploy/gcc-consumer-rebuild

FROM gcc-consumer-build-base AS gcc-apt-packages
RUN --network=none --mount=from=gcc-consumer-materials,source=/gcc-materials,target=/gcc-materials,ro \
  --mount=from=openssl-trixie-package,source=/evidence,target=/gcc-openssl-sdk,ro \
  python -B /app/deploy/gcc-consumer-rebuild/build.py prepare apt --sdk /gcc-openssl-sdk \
  && setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs \
    --inh-caps=-all --ambient-caps=-all --bounding-set=-all \
    python -B /app/deploy/gcc-consumer-rebuild/build.py build apt

FROM gcc-consumer-build-base AS gcc-icu-packages
RUN --network=none --mount=from=gcc-consumer-materials,source=/gcc-materials,target=/gcc-materials,ro \
  python -B /app/deploy/gcc-consumer-rebuild/build.py prepare icu \
  && setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs \
    --inh-caps=-all --ambient-caps=-all --bounding-set=-all \
    python -B /app/deploy/gcc-consumer-rebuild/build.py build icu

FROM gcc-consumer-build-base AS gcc-harfbuzz-packages
RUN --network=none --mount=from=gcc-consumer-materials,source=/gcc-materials,target=/gcc-materials,ro \
  --mount=from=gcc-icu-packages,source=/gcc-packages,target=/gcc-icu-sdk,ro \
  python -B /app/deploy/gcc-consumer-rebuild/build.py prepare harfbuzz --sdk /gcc-icu-sdk \
  && setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs \
    --inh-caps=-all --ambient-caps=-all --bounding-set=-all \
    python -B /app/deploy/gcc-consumer-rebuild/build.py build harfbuzz

FROM debian-rebuild-base AS gcc-native-wheels-materials
COPY --chmod=0444 deploy/gcc-native-wheels/build.py deploy/gcc-native-wheels/materials.lock /app/deploy/gcc-native-wheels/
RUN python -I -B /app/deploy/gcc-native-wheels/build.py acquire /inputs

FROM gcc-consumer-build-base AS gcc-native-wheels-build
COPY --from=gcc-native-wheels-materials /app/deploy/gcc-native-wheels/ /app/deploy/gcc-native-wheels/
COPY --chmod=0444 deploy/gcc-native-wheels/qualification.json /app/deploy/gcc-native-wheels/qualification.json
COPY --chmod=0444 deploy/gcc_consumer_runtime.py /app/deploy/gcc_consumer_runtime.py
COPY --chmod=0444 deploy/gcc-consumer-rebuild/native.py /app/deploy/gcc-consumer-rebuild/native.py
COPY --chmod=0444 qualification/debian_138_refresh/verify_refresh.py /app/qualification/debian_138_refresh/verify_refresh.py
RUN --network=none --mount=from=gcc-native-wheels-materials,source=/inputs,target=/inputs,ro \
  --mount=from=gcc-consumer-materials,source=/gcc-materials,target=/gcc-materials,ro \
  python -I -B /app/deploy/gcc-native-wheels/build.py prepare /inputs \
  && setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs \
    --inh-caps=-all --ambient-caps=-all --bounding-set=-all \
    python -I -B /app/deploy/gcc-native-wheels/build.py build /inputs

FROM scratch AS gcc-native-wheels-export
COPY --from=gcc-native-wheels-build /wheel-output/ /

FROM debian-rebuild-base AS cryptography-materials
COPY deploy/ /app/deploy/
COPY deploy/cryptography-shared/ /opt/cryptography-build/
RUN PYTHONPATH=/app python -B -P /opt/cryptography-build/build.py acquire

FROM openssl-release-stock AS cryptography-build
USER root
COPY --from=cryptography-materials /app/deploy/ /app/deploy/
COPY --from=cryptography-materials /opt/cryptography-build/ /opt/cryptography-build/
RUN --network=none \
  --mount=from=cryptography-materials,source=/cryptography-materials,target=/cryptography-materials,ro \
  --mount=from=openssl-trixie-package,source=/evidence,target=/openssl-packages,ro \
    PYTHONPATH=/app python -B -P /opt/cryptography-build/build.py install-sdk \
    && install -d -m 0755 -o 65534 -g 65534 /cryptography-output \
    && test -z "$(dpkg --audit)"
USER 65534:65534
RUN --network=none \
  --mount=from=cryptography-materials,source=/cryptography-materials,target=/cryptography-materials,ro \
    PYTHONPATH=/app python -B -P /opt/cryptography-build/build.py build

FROM debian-runtime-kerberos AS debian-runtime-openssl
RUN --network=none install -d -m 0755 /app/deploy/openssl-trixie-backport /usr/share/pamolive/openssl-trixie
COPY --chmod=0444 deploy/openssl_trixie_materials.py /app/deploy/
COPY --chmod=0444 deploy/openssl-trixie-backport/qualification-release.json /app/deploy/openssl-trixie-backport/
COPY --chmod=0444 deploy/openssl-trixie-backport/qualification-release.json /usr/share/pamolive/openssl-trixie/qualification.json
RUN --mount=from=openssl-trixie-package,source=/evidence,target=/tmp/openssl-packages,ro \
  set -eu; \
  ssl=/tmp/openssl-packages; version='3.5.10-1~deb13u0+pamolive1'; \
  PYTHONPATH=/app python -B -S -P -m deploy.openssl_trixie_materials --directory "$ssl" --release; \
  packages='libssl3t64 libssl-dev openssl openssl-provider-legacy'; \
  printf '%s\n' "Package: $packages" "Pin: version $version" 'Pin-Priority: 999' '' \
    "Package: $packages" 'Pin: version *' 'Pin-Priority: -1' > /etc/apt/preferences.d/00pamolive-openssl-backport; \
  apt-get update; \
  apt-get install -y --no-install-recommends --no-remove --reinstall \
    "$ssl/libssl3t64_${version}_amd64.deb" "$ssl/openssl_${version}_amd64.deb" \
    "$ssl/openssl-provider-legacy_${version}_amd64.deb"; \
  rm -rf /var/lib/apt/lists/*
RUN --network=none cd /app && python -B -m deploy.debian_refresh_inventory --kerberos-backport --openssl-backport --root / --output /tmp/debian-refresh-base.json && rm /tmp/debian-refresh-base.json

FROM debian-rebuild-base AS util-linux-trixie-package
COPY --chmod=0444 deploy/util-linux-trixie-backport/materials.sh deploy/util-linux-trixie-backport/source.sha256 deploy/util-linux-trixie-backport/patches.sha256 deploy/util-linux-trixie-backport/preimage.sha256 deploy/util-linux-trixie-backport/postimage.sha256 deploy/util-linux-trixie-backport/setarch-buildkit-test.patch /opt/util-linux-inputs/
RUN test -s /usr/share/keyrings/debian-archive-keyring.pgp \
 && chmod 0755 /opt/util-linux-inputs \
 && sed -i 's/^Types: deb$/Types: deb deb-src/' /etc/apt/sources.list.d/debian.sources \
 && grep -Fxq 'Types: deb deb-src' /etc/apt/sources.list.d/debian.sources \
 && apt-get -o APT::Update::Error-Mode=any update \
 && apt-get install -y --no-install-recommends --no-remove build-essential fakeroot quilt curl ca-certificates \
 && apt-get build-dep -y --arch-only --no-install-recommends 'util-linux=2.41.5-0+deb13u1' \
 && install -d -m 0755 -o _apt /work
WORKDIR /work
RUN sh /opt/util-linux-inputs/materials.sh acquire \
 && chown -R 65534:65534 /work \
 && rm -rf /var/lib/apt/lists/*
ENV HOME=/work
USER 65534:65534
RUN --network=none sh /opt/util-linux-inputs/materials.sh build

FROM debian-rebuild-base AS util-linux-trixie-export
COPY --chmod=0444 deploy/util-linux-trixie-backport/materials.sh /opt/util-linux-inputs/materials.sh
RUN install -d -m 0755 -o 65534 -g 65534 /evidence && chmod 0755 /opt/util-linux-inputs
USER 65534:65534
RUN --network=none --mount=from=util-linux-trixie-package,source=/work,target=/packages,ro \
  sh /opt/util-linux-inputs/materials.sh export

FROM debian-rebuild-base AS ncurses-trixie-package
COPY --chmod=0444 deploy/ncurses-trixie-backport/ /opt/ncurses-inputs/
RUN chmod 0755 /opt/ncurses-inputs \
 && sed -i 's|http://deb.debian.org/|https://deb.debian.org/|g; s/^Types: deb$/Types: deb deb-src/' /etc/apt/sources.list.d/debian.sources \
 && grep -Fxq 'Types: deb deb-src' /etc/apt/sources.list.d/debian.sources \
 && printf '%s\n' 'Acquire::Check-Valid-Until "true";' \
    'Acquire::AllowInsecureRepositories "false";' \
    'APT::Get::AllowUnauthenticated "false";' \
    'APT::Update::Error-Mode "any";' > /etc/apt/apt.conf.d/99pamolive-ncurses \
 && apt-get update \
 && apt-get install -y --no-install-recommends --no-remove build-essential fakeroot quilt curl ca-certificates \
    'libtinfo6=6.5+20250216-2' 'libncursesw6=6.5+20250216-2' 'ncurses-base=6.5+20250216-2' \
 && apt-get build-dep -y --arch-only --no-install-recommends 'ncurses=6.5+20250216-2' \
 && install -d -m 0755 -o _apt /work
WORKDIR /work
RUN sh /opt/ncurses-inputs/materials.sh acquire \
 && chown -R 65534:65534 /work \
 && rm -rf /var/lib/apt/lists/*
ENV HOME=/work
USER 65534:65534
RUN --network=none sh /opt/ncurses-inputs/materials.sh build

FROM debian-rebuild-base AS ncurses-trixie-export
COPY --chmod=0444 deploy/ncurses-trixie-backport/ /opt/ncurses-inputs/
RUN install -d -m 0755 -o 65534 -g 65534 /evidence && chmod 0755 /opt/ncurses-inputs
USER 65534:65534
RUN --network=none --mount=from=ncurses-trixie-package,source=/work,target=/packages,ro \
  sh /opt/ncurses-inputs/materials.sh export

FROM debian-rebuild-base AS glibc-trixie-package
COPY --chmod=0444 deploy/glibc-trixie-backport/ /opt/glibc-inputs/
RUN test -s /usr/share/keyrings/debian-archive-keyring.pgp \
 && chmod 0755 /opt/glibc-inputs \
 && sed -i 's|http://deb.debian.org/|https://deb.debian.org/|g; s/^Types: deb$/Types: deb deb-src/' /etc/apt/sources.list.d/debian.sources \
 && grep -Fxq 'Types: deb deb-src' /etc/apt/sources.list.d/debian.sources \
 && printf '%s\n' 'Acquire::Check-Valid-Until "true";' \
    'Acquire::AllowInsecureRepositories "false";' \
    'APT::Get::AllowUnauthenticated "false";' \
    'APT::Update::Error-Mode "any";' > /etc/apt/apt.conf.d/99pamolive-glibc \
 && apt-get update \
 && apt-get install -y --no-install-recommends --no-remove build-essential fakeroot quilt curl ca-certificates \
 && apt-get build-dep -y --arch-only --no-install-recommends 'glibc=2.41-12+deb13u5' \
 && install -d -m 0755 -o _apt /work
WORKDIR /work
RUN sh /opt/glibc-inputs/materials.sh acquire \
 && chown -R 65534:65534 /work \
 && rm -rf /var/lib/apt/lists/*
ENV HOME=/work
USER 65534:65534
RUN --network=none sh /opt/glibc-inputs/materials.sh build

FROM debian-rebuild-base AS sqlite-trixie-source
COPY deploy/sqlite-rebuild/source-apt.conf deploy/sqlite-rebuild/forky.sources deploy/sqlite-rebuild/materials.sh /opt/sqlite-inputs/
WORKDIR /opt/sqlite-source
RUN sh /opt/sqlite-inputs/materials.sh acquire

FROM debian-rebuild-base AS sqlite-trixie-package
COPY deploy/sqlite-rebuild/materials.sh deploy/sqlite-rebuild/source.sha256 deploy/sqlite-rebuild/prepare.py /opt/sqlite-inputs/
RUN sh /opt/sqlite-inputs/materials.sh toolchain
COPY --from=sqlite-trixie-source /opt/sqlite-source/ /opt/sqlite-build/
RUN --network=none sh /opt/sqlite-inputs/materials.sh prepare
USER 65534:65534
WORKDIR /opt/sqlite-build/tree
ENV HOME=/opt/sqlite-build LC_ALL=C.UTF-8
RUN --network=none dpkg-checkbuilddeps && dpkg-buildpackage -b -us -uc -j2

FROM debian-rebuild-base AS acl-trixie-source
COPY deploy/acl-rebuild/source-apt.conf deploy/acl-rebuild/forky.sources deploy/acl-rebuild/materials.sh /opt/acl-inputs/
WORKDIR /opt/acl-source
RUN sh /opt/acl-inputs/materials.sh acquire

FROM debian-rebuild-base AS acl-path-materials
COPY --chmod=0444 deploy/acl_path_backport.py /opt/acl-inputs/
RUN python -I -B /opt/acl-inputs/acl_path_backport.py acquire-sdk /acl-sdk

FROM openssl-release-stock AS acl-product-package
USER root
COPY --chmod=0444 deploy/acl_path_backport.py /app/deploy/
COPY --chmod=0444 deploy/acl-rebuild/source.sha256 deploy/acl-rebuild/pathname-compatibility-descriptors.patch /app/deploy/acl-rebuild/
RUN --network=none chmod 0755 /app /app/deploy /app/deploy/acl-rebuild
RUN --network=none --mount=from=acl-trixie-source,source=/opt/acl-source,target=/acl-source,ro \
  --mount=from=acl-path-materials,source=/acl-sdk,target=/acl-sdk,ro \
  python -I -B /app/deploy/acl_path_backport.py install-sdk /acl-sdk \
  && setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs \
    --inh-caps=-all --ambient-caps=-all --bounding-set=-all \
    python -I -B /app/deploy/acl_path_backport.py build /acl-source

FROM debian-rebuild-base AS acl-trixie-package
COPY deploy/acl-rebuild/materials.sh deploy/acl-rebuild/source.sha256 deploy/acl-rebuild/prepare.py /opt/acl-inputs/
RUN sh /opt/acl-inputs/materials.sh toolchain
COPY --from=acl-trixie-source /opt/acl-source/ /opt/acl-build/
RUN --network=none sh /opt/acl-inputs/materials.sh prepare
USER 65534:65534
WORKDIR /opt/acl-build/tree
ENV HOME=/opt/acl-build LC_ALL=C.UTF-8
RUN --network=none dpkg-checkbuilddeps && dpkg-buildpackage -b -us -uc -j2

FROM debian-rebuild-base AS acl-consumer-inputs
COPY --chmod=0444 \
  deploy/acl-rebuild/consumers/materials.sh \
  deploy/acl-rebuild/consumers/prepare_consumer.py \
  deploy/acl-rebuild/consumers/libacl.sha256 \
  deploy/acl-rebuild/consumers/coreutils-source.sha256 \
  deploy/acl-rebuild/consumers/coreutils-preimage.sha256 \
  deploy/acl-rebuild/consumers/coreutils-postimage.sha256 \
  deploy/acl-rebuild/consumers/coreutils-patch.sha256 \
  deploy/acl-rebuild/consumers/coreutils-descriptor.patch \
  deploy/acl-rebuild/consumers/sed-source.sha256 \
  deploy/acl-rebuild/consumers/sed-preimage.sha256 \
  deploy/acl-rebuild/consumers/sed-postimage.sha256 \
  deploy/acl-rebuild/consumers/sed-patch.sha256 \
  deploy/acl-rebuild/consumers/sed-descriptor.patch \
  deploy/acl-rebuild/consumers/tar-source.sha256 \
  deploy/acl-rebuild/consumers/tar-preimage.sha256 \
  deploy/acl-rebuild/consumers/tar-postimage.sha256 \
  deploy/acl-rebuild/consumers/tar-patch.sha256 \
  deploy/acl-rebuild/consumers/tar-descriptor.patch \
  /opt/acl-consumer-inputs/
RUN --network=none chmod 0755 /opt/acl-consumer-inputs

FROM acl-consumer-inputs AS acl-coreutils-source
RUN sh /opt/acl-consumer-inputs/materials.sh acquire coreutils

FROM acl-consumer-inputs AS acl-coreutils-package
RUN sh /opt/acl-consumer-inputs/materials.sh toolchain coreutils
COPY --from=acl-coreutils-source /opt/coreutils-source/ /opt/coreutils-build/
RUN --network=none --mount=from=acl-trixie-package,source=/opt/acl-build,target=/acl-packages,ro \
  sh /opt/acl-consumer-inputs/materials.sh prepare coreutils
USER 65534:65534
WORKDIR /opt/coreutils-build/tree
ENV HOME=/opt/coreutils-build LC_ALL=C.UTF-8 DEB_BUILD_OPTIONS=parallel=2
RUN --network=none sh /opt/acl-consumer-inputs/materials.sh build coreutils

FROM acl-consumer-inputs AS acl-sed-source
RUN sh /opt/acl-consumer-inputs/materials.sh acquire sed

FROM acl-consumer-inputs AS acl-sed-package
RUN sh /opt/acl-consumer-inputs/materials.sh toolchain sed
COPY --from=acl-sed-source /opt/sed-source/ /opt/sed-build/
RUN --network=none --mount=from=acl-trixie-package,source=/opt/acl-build,target=/acl-packages,ro \
  sh /opt/acl-consumer-inputs/materials.sh prepare sed
USER 65534:65534
WORKDIR /opt/sed-build/tree
ENV HOME=/opt/sed-build LC_ALL=C.UTF-8 DEB_BUILD_OPTIONS=parallel=2
RUN --network=none sh /opt/acl-consumer-inputs/materials.sh build sed

FROM acl-consumer-inputs AS acl-tar-source
RUN sh /opt/acl-consumer-inputs/materials.sh acquire tar

FROM acl-consumer-inputs AS acl-tar-package
RUN sh /opt/acl-consumer-inputs/materials.sh toolchain tar
COPY --from=acl-tar-source /opt/tar-source/ /opt/tar-build/
RUN --network=none --mount=from=acl-trixie-package,source=/opt/acl-build,target=/acl-packages,ro \
  sh /opt/acl-consumer-inputs/materials.sh prepare tar
USER 65534:65534
WORKDIR /opt/tar-build/tree
ENV HOME=/opt/tar-build LC_ALL=C.UTF-8 DEB_BUILD_OPTIONS=parallel=2
RUN --network=none sh /opt/acl-consumer-inputs/materials.sh build tar

FROM scratch AS acl-consumer-packages
COPY --from=acl-coreutils-package /opt/coreutils-build/coreutils_9.7-3+pamolive1_amd64.deb /
COPY --from=acl-sed-package /opt/sed-build/sed_4.9-2+deb13u1+pamolive1_amd64.deb /
COPY --from=acl-tar-package /opt/tar-build/tar_1.35+dfsg-3.1+pamolive1_amd64.deb /

FROM debian-rebuild-base AS sasl-trixie-source
COPY deploy/sasl-rebuild/forky.sources deploy/sasl-rebuild/source-apt.conf deploy/sasl-rebuild/source.sha256 deploy/sasl-rebuild/materials.sh /opt/sasl-inputs/
WORKDIR /opt/sasl-source
RUN sh /opt/sasl-inputs/materials.sh acquire

FROM debian-rebuild-base AS sasl-trixie-package
COPY --chmod=0444 deploy/sasl-rebuild/materials.sh deploy/sasl-rebuild/source.sha256 /opt/sasl-inputs/
RUN sh /opt/sasl-inputs/materials.sh toolchain
WORKDIR /opt/sasl-build
COPY --from=sasl-trixie-source /opt/sasl-source/ ./
RUN --network=none sh /opt/sasl-inputs/materials.sh prepare
USER 65534:65534
WORKDIR /opt/sasl-build/tree
ENV HOME=/opt/sasl-build LC_ALL=C.UTF-8 DEB_BUILD_OPTIONS=parallel=2
RUN --network=none sh /opt/sasl-inputs/materials.sh build

FROM debian-rebuild-base AS cairo-trixie-source
COPY deploy/cairo-headless/trixie.sources deploy/cairo-headless/source-apt.conf deploy/cairo-headless/source.sha256 deploy/cairo-headless/materials.sh /opt/cairo-inputs/
WORKDIR /opt/cairo-source
RUN sh /opt/cairo-inputs/materials.sh acquire

FROM debian-rebuild-base AS cairo-trixie-package
COPY --chmod=0444 deploy/cairo-headless/source.sha256 deploy/cairo-headless/prepare.py deploy/cairo-headless/disabled-exports.txt deploy/cairo-headless/materials.sh /opt/cairo-inputs/
RUN sh /opt/cairo-inputs/materials.sh toolchain
WORKDIR /opt/cairo-build
COPY --from=cairo-trixie-source /opt/cairo-source/ ./
RUN --network=none sh /opt/cairo-inputs/materials.sh prepare
USER 65534:65534
WORKDIR /opt/cairo-build/tree
ENV HOME=/opt/cairo-build LC_ALL=C.UTF-8 DEB_BUILD_OPTIONS=parallel=2
RUN --network=none sh /opt/cairo-inputs/materials.sh build

FROM debian-runtime AS expat-prepared
RUN --mount=from=debian-refresh-inputs,source=/opt/pamolive-apt-cache,target=/tmp/debian-refresh-archives,ro \
  archives=/tmp/debian-refresh-archives && apt-get update \
  && apt-get install -y --no-install-recommends build-essential binutils patch gpg=2.4.7-21+deb13u1+b5 dpkg-dev debhelper autoconf automake libtool pkg-config docbook-to-man docbook2x libexpat1-dev=2.9.0-1~deb13u1 ca-certificates \
    "$archives/libc6-dev_2.41-12+deb13u5_amd64.deb" "$archives/libc-dev-bin_2.41-12+deb13u5_amd64.deb" \
  && rm -rf /var/lib/apt/lists/*
COPY deploy/expat-remediation/ /opt/expat4/
RUN python -I -B -S /opt/expat4/download.py /expat-materials
# Only these pinned public inputs become traversable by the non-root GPG preflight.
# Files remain root-owned0444; its supervisor journal remains private0700.
RUN --network=none chmod 0755 /expat-materials
FROM expat-prepared AS expat-source-builder
RUN --network=none python -I -B -S /opt/expat4/abi_gate.py capture /expat-before
RUN --network=none python -I -B -S /opt/expat4/build_debian.py /expat-materials /expat-packages
RUN --network=none python -I -B -S /opt/expat4/source_audit.py /expat-materials /expat-source-audit.json
RUN --network=none python -I -B -S /opt/expat4/check_sanitizer.py /expat-materials /expat-sanitizer

FROM expat-prepared AS expat-python-builder
COPY --from=expat-source-builder /expat-packages/runtime/ /tmp/expat-runtime/
COPY --from=expat-source-builder /expat-packages/sdk/ /tmp/expat-sdk/
COPY --from=expat-source-builder /expat-before/ABI.json /expat-before.json
RUN --network=none dpkg --install /tmp/expat-runtime/*.deb /tmp/expat-sdk/*.deb && rm -r /tmp/expat-runtime /tmp/expat-sdk
RUN --network=none python -I -B -S /opt/expat4/build_python_xml.py --optimization-policy xml-local-no-pgo-v1 /expat-materials /python-xml-build
RUN --network=none install -m 0755 /python-xml-build/pyexpat.cpython-312-x86_64-linux-gnu.so /usr/local/lib/python3.12/lib-dynload/pyexpat.cpython-312-x86_64-linux-gnu.so && install -m 0755 /python-xml-build/_elementtree.cpython-312-x86_64-linux-gnu.so /usr/local/lib/python3.12/lib-dynload/_elementtree.cpython-312-x86_64-linux-gnu.so
RUN --network=none python -I -B -S /opt/expat4/abi_gate.py capture /usr/share/pamolive/expat4/after && python -I -B -S /opt/expat4/abi_gate.py compare /expat-before.json /usr/share/pamolive/expat4/after/ABI.json
RUN --network=none python -I -B -S /opt/expat4/qualify_linux.py /expat-materials /expat-tests

FROM debian-runtime-openssl AS expat-runtime
COPY --from=expat-source-builder /expat-packages/runtime/ /tmp/expat-runtime/
RUN --network=none dpkg --install /tmp/expat-runtime/*.deb && rm -r /tmp/expat-runtime
COPY --from=expat-python-builder /usr/local/lib/python3.12/lib-dynload/pyexpat.cpython-312-x86_64-linux-gnu.so /usr/local/lib/python3.12/lib-dynload/
COPY --from=expat-python-builder /usr/local/lib/python3.12/lib-dynload/_elementtree.cpython-312-x86_64-linux-gnu.so /usr/local/lib/python3.12/lib-dynload/
COPY --from=expat-python-builder /usr/share/pamolive/expat4/after/ABI.json /usr/share/pamolive/expat4/after/ABI.json
COPY --from=expat-python-builder /expat-before.json /usr/share/pamolive/expat4/before.json
COPY --from=expat-python-builder /python-xml-build/BUILD.json /usr/share/pamolive/expat4/python-xml-build.json
COPY --from=expat-python-builder /expat-tests/QUALIFICATION.json /usr/share/pamolive/expat4/qualification.json
COPY --from=expat-source-builder /expat-packages/SOURCE-REBUILD.json /usr/share/pamolive/expat4/source-rebuild.json
COPY --from=expat-source-builder /expat-source-audit.json /usr/share/pamolive/expat4/source-audit.json
COPY --from=expat-source-builder /expat-sanitizer/SANITIZER.json /usr/share/pamolive/expat4/sanitizer.json
COPY deploy/expat-remediation/common.py deploy/expat-remediation/bounded_io.py deploy/expat-remediation/verify_runtime.py deploy/expat-remediation/run_python_case.py deploy/expat-remediation/python_cases.py /usr/local/libexec/pamolive-expat4/
RUN --network=none python -I -B -S /usr/local/libexec/pamolive-expat4/verify_runtime.py /usr/share/pamolive/expat4/runtime-base
RUN --network=none find /usr/share/pamolive/expat4 -type d -exec chmod 0755 {} + && find /usr/share/pamolive/expat4 -type f -exec chmod 0444 {} +

FROM expat-runtime AS expat-sdk
RUN --mount=from=debian-refresh-inputs,source=/opt/pamolive-apt-cache,target=/tmp/debian-refresh-archives,ro \
  --mount=from=krb5-trixie-package,source=/work,target=/tmp/krb5-packages,ro \
  --mount=from=openssl-trixie-package,source=/evidence,target=/tmp/openssl-packages,ro \
  set -eu; \
  archives=/tmp/debian-refresh-archives; krb=/tmp/krb5-packages; version='1.21.3-5+deb13u2+pamolive1'; \
  ssl=/tmp/openssl-packages; ssl_version='3.5.10-1~deb13u0+pamolive1'; \
  PYTHONPATH=/app python -B -S -P -m deploy.krb5_trixie_materials --directory "$krb" --sdk; \
  PYTHONPATH=/app python -B -S -P -m deploy.openssl_trixie_materials --directory "$ssl" --release --sdk; \
  apt-get update; \
  apt-get install -y --no-install-recommends --no-remove \
    "$archives/libc6-dev_2.41-12+deb13u5_amd64.deb" "$archives/libc-dev-bin_2.41-12+deb13u5_amd64.deb" \
    "$krb/libkrb5-dev_${version}_amd64.deb" "$krb/krb5-multidev_${version}_amd64.deb" \
    "$krb/libgssrpc4t64_${version}_amd64.deb" "$krb/libkadm5clnt-mit12_${version}_amd64.deb" \
    "$krb/libkadm5srv-mit12_${version}_amd64.deb" "$krb/libkdb5-10t64_${version}_amd64.deb" \
    "$ssl/libssl-dev_${ssl_version}_amd64.deb"; \
  rm -rf /var/lib/apt/lists/*
COPY --from=expat-source-builder /expat-packages/sdk/ /tmp/expat-sdk/
RUN --network=none dpkg --install /tmp/expat-sdk/*.deb && rm -r /tmp/expat-sdk

FROM expat-sdk AS freerdp-builder
ARG JANSSON_DEBIAN_VERSION
COPY --chmod=0444 deploy/cairo-headless/materials.sh deploy/cairo-headless/package.sha256 /opt/cairo-inputs/
RUN --mount=from=cairo-trixie-package,source=/opt/cairo-build,target=/packages,ro \
  cairo='1.18.4-1+pamolive13u1' \
  && sh /opt/cairo-inputs/materials.sh verify-packages /packages \
  && apt-get update && apt-get upgrade -y \
  && apt-get install -y --no-install-recommends --no-remove build-essential cmake pkg-config curl ca-certificates gnupg patchelf zlib1g-dev libjpeg62-turbo-dev libjansson-dev=${JANSSON_DEBIAN_VERSION} patch libicu-dev liburiparser-dev \
    "/packages/libcairo2_${cairo}_amd64.deb" "/packages/libcairo2-dev_${cairo}_amd64.deb" \
    "/packages/libcairo-gobject2_${cairo}_amd64.deb" "/packages/libcairo-script-interpreter2_${cairo}_amd64.deb" \
  && test "$(dpkg-query -W -f='${Version}' libcairo2-dev)" = "$cairo" \
  && rm -rf /var/lib/apt/lists/*
RUN --network=none cd /app && python -B -m deploy.debian_refresh_inventory --kerberos-backport --openssl-backport --root / --sdk --output /tmp/debian-refresh-sdk.json && rm /tmp/debian-refresh-sdk.json
COPY deploy/build-freerdp.sh /build-freerdp.sh
RUN --network=none test "$(dpkg-query --show --showformat='${Version}' libexpat1)" = '2.10.0-1+pamolive4' && test "$(dpkg-query --show --showformat='${Version}' libexpat1-dev)" = '2.10.0-1+pamolive4'
COPY deploy/freerdp-jansson-compat.patch /freerdp-jansson-compat.patch
COPY --chmod=0444 deploy/gcc_consumer_runtime.py /app/deploy/
COPY --chmod=0444 deploy/gcc-consumer-rebuild/build.py deploy/gcc-consumer-rebuild/materials.py deploy/gcc-consumer-rebuild/materials.lock deploy/gcc-consumer-rebuild/native.py /app/deploy/gcc-consumer-rebuild/
RUN --mount=from=gcc-consumer-materials,source=/gcc-materials,target=/gcc-materials,ro \
  PYTHONPATH=/app python -B /app/deploy/gcc-consumer-rebuild/native.py freerdp

FROM freerdp-builder AS guacd-builder
ENV PKG_CONFIG_PATH=/opt/pamolive-freerdp/lib/pkgconfig LD_LIBRARY_PATH=/opt/pamolive-freerdp/lib
RUN apt-get update && apt-get upgrade -y \
  && apt-get install -y --no-install-recommends --no-remove libtool-bin libcairo2-dev=1.18.4-1+pamolive13u1 libpng-dev libpango1.0-dev libssh2-1-dev uuid-dev \
  && test "$(dpkg-query -W -f='${Version}' libcairo2)" = '1.18.4-1+pamolive13u1' \
  && rm -rf /var/lib/apt/lists/*
RUN --network=none cd /app && python -B -m deploy.debian_refresh_inventory --kerberos-backport --openssl-backport --root / --sdk --output /tmp/debian-refresh-sdk.json && rm /tmp/debian-refresh-sdk.json
COPY deploy/build-guacd.sh /build-guacd.sh
COPY deploy/guacd-deny-rdp-redirection.patch /guacd-deny-rdp-redirection.patch
COPY deploy/guacd-freerdp3-gdi-lifecycle.patch /guacd-freerdp3-gdi-lifecycle.patch
RUN --network=none test "$(dpkg-query --show --showformat='${Version}' libexpat1)" = '2.10.0-1+pamolive4' && test "$(dpkg-query --show --showformat='${Version}' libexpat1-dev)" = '2.10.0-1+pamolive4'
RUN --mount=from=gcc-consumer-materials,source=/gcc-materials,target=/gcc-materials,ro \
  PYTHONPATH=/app python -B /app/deploy/gcc-consumer-rebuild/native.py guacd

FROM expat-sdk AS directory-builder
ARG LIBPQ_DEBIAN_VERSION
RUN apt-get update && apt-get upgrade -y && apt-get install -y --no-install-recommends build-essential libldap2-dev libsasl2-dev libpq-dev=${LIBPQ_DEBIAN_VERSION} libpq5=${LIBPQ_DEBIAN_VERSION} && rm -rf /var/lib/apt/lists/*
COPY --chmod=0444 deploy/sasl-rebuild/materials.sh deploy/sasl-rebuild/package.sha256 /opt/sasl-inputs/
RUN --network=none --mount=from=sasl-trixie-package,source=/opt/sasl-build,target=/tmp/pamolive-sasl-build,ro \
  sh /opt/sasl-inputs/materials.sh install-sdk /tmp/pamolive-sasl-build
RUN --network=none cd /app && python -B -m deploy.debian_refresh_inventory --kerberos-backport --openssl-backport --root / --sdk --output /tmp/debian-refresh-sdk.json && rm /tmp/debian-refresh-sdk.json
RUN --network=none test "$(dpkg-query --show --showformat='${Version}' libexpat1)" = '2.10.0-1+pamolive4' && test "$(dpkg-query --show --showformat='${Version}' libexpat1-dev)" = '2.10.0-1+pamolive4'
COPY --chmod=0444 requirements-bootstrap.lock requirements-python-runtime-linux.lock requirements-python-build-tools-linux.lock requirements-python-native-sources-linux.lock requirements-python-native-test-linux.lock /opt/python-build-inputs/
COPY --chmod=0444 deploy/python_materials.py deploy/native_inventory.py deploy/python-materials.linux-amd64.json /opt/python-build-inputs/
COPY --chmod=0444 qualification/python_native_provenance/validate_observations.py /opt/python-build-inputs/
COPY --chmod=0555 qualification/python_native_provenance/compiler_probe.py /opt/compiler-probe
RUN umask 022 && chmod 0755 /opt/python-build-inputs \
  && python -B /opt/python-build-inputs/python_materials.py acquire \
    --manifest /opt/python-build-inputs/python-materials.linux-amd64.json \
    --locks /opt/python-build-inputs --output /opt/python-inputs
ENV PIP_CONFIG_FILE=/dev/null PIP_DISABLE_PIP_VERSION_CHECK=1
RUN --network=none python -m pip install --no-compile --no-cache-dir --no-index \
    --find-links=/opt/python-inputs/bootstrap --only-binary=:all: --no-deps --require-hashes \
    -r /opt/python-build-inputs/requirements-bootstrap.lock \
  && python -m pip install --no-compile --no-cache-dir --no-index \
    --find-links=/opt/python-inputs/build-tools --only-binary=:all: --no-deps --require-hashes \
    -r /opt/python-build-inputs/requirements-python-build-tools-linux.lock \
  && install -d -m 0700 -o 65534 -g 65534 /opt/directory-wheels /opt/trace /opt/python-build
USER 65534:65534
RUN --network=none set -eu; \
  umask 022; inputs=/opt/python-build-inputs; output=/opt/python-build/evidence; \
  HOME=/tmp LC_ALL=C.UTF-8 PATH=/usr/local/bin:/usr/bin:/bin \
    CC=/opt/compiler-probe LDSHARED='/opt/compiler-probe -shared' CXX=/bin/false \
    python -m pip wheel --no-cache-dir --no-index --find-links=/opt/python-inputs/sources \
      --no-binary=:all: --no-build-isolation --check-build-dependencies --no-deps --require-hashes \
      --wheel-dir /opt/directory-wheels -r "$inputs/requirements-python-native-sources-linux.lock"; \
  python -B "$inputs/python_materials.py" capture-derived \
    --manifest "$inputs/python-materials.linux-amd64.json" --locks "$inputs" \
    --inputs /opt/python-inputs --wheels /opt/directory-wheels --output "$output"; \
  python -B "$inputs/validate_observations.py" --product-build; \
  cp "$inputs/python-materials.linux-amd64.json" "$inputs/requirements-bootstrap.lock" \
    "$inputs"/requirements-python-*.lock "$output/"
RUN --network=none set -eu; \
  mkdir /opt/python-build/product-inputs; \
  for wheel in /opt/python-inputs/runtime-inputs/*.whl; do \
    case "${wheel##*/}" in \
      cryptography-50.0.2-*.whl|bcrypt-5.0.0-*.whl|cbor2-6.2.1-*.whl|cffi-2.1.1-*.whl|websockets-17.4-*.whl) ;; \
      *) cp "$wheel" /opt/python-build/product-inputs/ ;; \
    esac; \
  done

FROM expat-runtime AS runtime-build
ARG JANSSON_DEBIAN_VERSION
ARG LIBPQ_DEBIAN_VERSION
COPY --chmod=0444 deploy/cairo-headless/materials.sh deploy/cairo-headless/package.sha256 /opt/cairo-inputs/
RUN --mount=from=cairo-trixie-package,source=/opt/cairo-build,target=/packages,ro \
  cairo='1.18.4-1+pamolive13u1' \
  && sh /opt/cairo-inputs/materials.sh verify-packages /packages \
  && apt-get update && apt-get upgrade -y \
  && apt-get install -y --no-install-recommends --no-remove "/packages/libcairo2_${cairo}_amd64.deb" libpng16-16t64 libjpeg62-turbo libpango-1.0-0 libpangocairo-1.0-0 libssh2-1t64 libssl3t64 libjansson4=${JANSSON_DEBIAN_VERSION} libkrb5-3 libgssapi-krb5-2 libicu76 liburiparser1 zlib1g fonts-dejavu-core libldap2 libsasl2-2 libpq5=${LIBPQ_DEBIAN_VERSION} \
  && test "$(dpkg-query -W -f='${Version}' libcairo2)" = "$cairo" \
  && rm -rf /opt/cairo-inputs /var/lib/apt/lists/*
COPY --from=freerdp-builder /opt/pamolive-freerdp/lib /opt/pamolive-freerdp/lib
COPY --from=freerdp-builder /opt/pamolive-freerdp/share/pamolive-freerdp /opt/pamolive-freerdp/share/pamolive-freerdp
COPY --from=guacd-builder /opt/pamolive-guac /opt/pamolive-guac
ENV LD_LIBRARY_PATH=/opt/pamolive-freerdp/lib:/opt/pamolive-guac/lib

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PSYCOPG_IMPL=c
WORKDIR /app
RUN useradd --uid 1000 --create-home --shell /usr/sbin/nologin pamolive && useradd --uid 1001 --no-create-home --shell /usr/sbin/nologin pamolive-guacd
COPY requirements.lock requirements-bootstrap.lock requirements-python-runtime-linux.lock ./
COPY --from=directory-builder /opt/python-build/product-inputs /opt/python-wheels
COPY --from=cryptography-build /cryptography-output/ /opt/python-wheels/
COPY --from=gcc-native-wheels-export / /opt/python-wheels/
COPY --from=directory-builder /opt/directory-wheels /opt/directory-wheels
RUN --network=none install -d -m 0755 /usr/share/pamolive/python-materials
COPY --from=directory-builder --chown=0:0 --chmod=0444 \
  /opt/python-build/evidence/compiler-build.json \
  /opt/python-build/evidence/compiler-observations.json \
  /opt/python-build/evidence/derived-manifest.json \
  /opt/python-build/evidence/python-materials.linux-amd64.json \
  /opt/python-build/evidence/requirements-bootstrap.lock \
  /opt/python-build/evidence/requirements-python-build-tools-linux.lock \
  /opt/python-build/evidence/requirements-python-derived-linux.lock \
  /opt/python-build/evidence/requirements-python-native-sources-linux.lock \
  /opt/python-build/evidence/requirements-python-native-test-linux.lock \
  /opt/python-build/evidence/requirements-python-runtime-linux.lock \
  /usr/share/pamolive/python-materials/
COPY --chown=0:0 --chmod=0444 deploy/cryptography-shared/qualification.json /usr/share/pamolive/python-materials/cryptography-shared.json
COPY --chown=0:0 --chmod=0444 deploy/cryptography-shared/requirements-python-product-linux.lock /usr/share/pamolive/python-materials/requirements-python-product-linux.lock
COPY --chown=0:0 --chmod=0444 deploy/gcc-native-wheels/qualification.json /usr/share/pamolive/python-materials/gcc-native-wheels.json
COPY --chown=0:0 --chmod=0444 deploy/gcc_native_wheels.py /app/deploy/gcc_native_wheels.py
COPY deploy/ensurepip_bundle.py /tmp/ensurepip_bundle.py
RUN --network=none python -B /tmp/ensurepip_bundle.py --wheel /opt/python-wheels/pip-26.3-py3-none-any.whl && rm /tmp/ensurepip_bundle.py
RUN --network=none export PIP_CONFIG_FILE=/dev/null PIP_DISABLE_PIP_VERSION_CHECK=1 \
  && python -I -B /app/deploy/gcc_native_wheels.py lock \
  && python -m pip install --no-compile --no-cache-dir --no-index --find-links=/opt/python-wheels --only-binary=:all: --no-deps --require-hashes -r requirements-bootstrap.lock \
  && python -m pip install --no-compile --no-cache-dir --no-index --find-links=/opt/python-wheels --only-binary=:all: --no-deps --require-hashes -r /usr/share/pamolive/python-materials/requirements-python-effective-linux.lock \
  && python -m pip install --no-compile --no-cache-dir --no-index --find-links=/opt/directory-wheels --only-binary=:all: --no-deps --require-hashes -r /usr/share/pamolive/python-materials/requirements-python-derived-linux.lock \
  && python -I -B /app/deploy/gcc_native_wheels.py verify-installed \
  && python -m pip check && rm -r /opt/python-wheels /opt/directory-wheels
COPY manage.py pyproject.toml README.md LICENSE .env.example ./
COPY config/ ./config/
COPY deploy/ ./deploy/
COPY docs/ ./docs/
COPY examples/ ./examples/
COPY integrations/ ./integrations/
COPY platform_core/ ./platform_core/
COPY platform_modules/ ./platform_modules/
COPY templates/ ./templates/
COPY tests/ ./tests/
COPY third_party/ ./third_party/
RUN --network=none --mount=from=sqlite-trixie-package,source=/opt/sqlite-build,target=/tmp/pamolive-sqlite-build,ro \
  set -eu; \
  package=/tmp/pamolive-sqlite-build/libsqlite3-0_3.54.1-2~pamolive13u1_amd64.deb; \
  python -I -B -S deploy/sqlite-rebuild/check_runtime.py --package "$package"; \
  dpkg --install "$package"; \
  test -z "$(dpkg --audit)"; \
  python -I -B -S deploy/sqlite-rebuild/check_runtime.py
RUN --network=none --mount=from=acl-product-package,source=/work,target=/tmp/pamolive-acl-build,ro \
  python -I -B deploy/acl_path_backport.py install /tmp/pamolive-acl-build
RUN --network=none --mount=from=sasl-trixie-package,source=/opt/sasl-build,target=/tmp/pamolive-sasl-build,ro \
  sh deploy/sasl-rebuild/materials.sh install-runtime /tmp/pamolive-sasl-build
RUN --network=none --mount=from=util-linux-trixie-export,source=/evidence,target=/packages,ro \
  set -eu; \
  python -B -m deploy.util_linux_trixie_materials --directory /packages; \
  python -B -m deploy.util_linux_trixie_materials --privilege-profile >/tmp/privileged-before.json; \
  sh /app/deploy/util-linux-trixie-backport/materials.sh install; \
  apt-get check; \
  python -B -m deploy.util_linux_trixie_materials --privilege-profile >/tmp/privileged-after.json; \
  cmp /tmp/privileged-before.json /tmp/privileged-after.json; \
  rm /tmp/privileged-before.json /tmp/privileged-after.json; \
  install -d -m 0755 /usr/share/pamolive/util-linux-trixie; \
  install -m 0444 deploy/util-linux-trixie-backport/qualification.json /usr/share/pamolive/util-linux-trixie/qualification.json
RUN --network=none --mount=from=ncurses-trixie-export,source=/evidence,target=/packages,ro \
  --mount=from=ncurses-trixie-export,source=/opt/ncurses-inputs,target=/opt/ncurses-inputs,ro \
  (cd /packages && sha256sum --check --strict /app/deploy/ncurses-trixie-backport/package.sha256) \
  && sh /opt/ncurses-inputs/materials.sh install \
  && apt-get check \
  && test -f /usr/bin/infocmp && test -x /usr/bin/infocmp && test ! -L /usr/bin/infocmp \
  && sha256sum --check --strict deploy/ncurses-trixie-backport/installed.sha256 \
  && install -d -m 0755 /usr/share/pamolive/ncurses-trixie \
  && install -m 0444 deploy/ncurses-trixie-backport/qualification.json /usr/share/pamolive/ncurses-trixie/qualification.json
RUN --network=none --mount=from=glibc-trixie-package,source=/work,target=/packages,ro \
  set -eu; \
  python -B -m deploy.glibc_trixie_materials --directory /packages; \
  version='2.41-12+deb13u5+pamolive1'; \
  dpkg --install "/packages/libc6_${version}_amd64.deb" "/packages/libc-bin_${version}_amd64.deb"; \
  audit=$(dpkg --audit); test -z "$audit"; \
  apt-get check; \
  install -d -m 0755 /usr/share/pamolive/glibc-trixie; \
  install -m 0444 deploy/glibc-trixie-backport/qualification.json /usr/share/pamolive/glibc-trixie/qualification.json
RUN --network=none --mount=from=acl-consumer-packages,source=/,target=/tmp/pamolive-acl-consumers,ro \
  set -eu; \
  python -B -m deploy.util_linux_trixie_materials --privilege-profile >/tmp/acl-privilege-before.json; \
  sh deploy/acl-rebuild/consumers/materials.sh install /tmp/pamolive-acl-consumers; \
  python -B -m deploy.util_linux_trixie_materials --privilege-profile >/tmp/acl-privilege-after.json; \
  cmp /tmp/acl-privilege-before.json /tmp/acl-privilege-after.json; \
  rm /tmp/acl-privilege-before.json /tmp/acl-privilege-after.json
COPY --chown=0:0 --chmod=0444 deploy/acl-rebuild/consumer-qualification.json /usr/share/pamolive/acl-consumers/qualification.json
RUN --network=none --mount=from=gcc-apt-packages,source=/gcc-packages,target=/tmp/gcc-apt,ro \
  --mount=from=gcc-icu-packages,source=/gcc-packages,target=/tmp/gcc-icu,ro \
  --mount=from=gcc-harfbuzz-packages,source=/gcc-packages,target=/tmp/gcc-harfbuzz,ro \
  PYTHONPATH=/app python -B deploy/gcc-consumer-rebuild/install.py install \
    --apt /tmp/gcc-apt --icu /tmp/gcc-icu --harfbuzz /tmp/gcc-harfbuzz
RUN python deploy/native_inventory.py --capture --output /opt/pamolive-native-manifest.json
RUN python manage.py collectstatic --noinput
USER 65534:65534
RUN --network=none python -B -m deploy.debian_refresh_inventory --kerberos-backport --openssl-backport --util-linux-backport --glibc-backport --root / --output /tmp/debian-refresh-runtime.json && rm /tmp/debian-refresh-runtime.json
RUN --network=none python -B -m deploy.shared_openssl
RUN --network=none PYTHONPATH=/app python -B deploy/gcc-consumer-rebuild/install.py verify
RUN --network=none sha256sum --check --strict deploy/ncurses-trixie-backport/installed.sha256
USER root
EXPOSE 8000
HEALTHCHECK --interval=20s --timeout=5s --start-period=20s CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health/', timeout=4)"
CMD ["python", "deploy/runtime.py"]

# Recheck active files after all product APT/Python installs, before the clean snapshot.
RUN --network=none python -I -B -S /usr/local/libexec/pamolive-expat4/verify_runtime.py /usr/share/pamolive/expat4/runtime-product && find /usr/share/pamolive/expat4 -type d -exec chmod 0755 {} + && find /usr/share/pamolive/expat4 -type f -exec chmod 0444 {} +

FROM scratch AS runtime-copy
# No --chown/--chmod: retain stage numeric ownership, modes and symlink nodes.
COPY --from=runtime-build / /
ENV PATH=/usr/local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LANG=C.UTF-8 GPG_KEY=7169605F62C751356D054A26A821E680E5FA6305 PYTHON_VERSION=3.12.16 PYTHON_SHA256=b5796915dc45ff745cfb4e990a7e7c93d6f546328a102ce31448d69ebc37575c
ENV LD_LIBRARY_PATH=/opt/pamolive-freerdp/lib:/opt/pamolive-guac/lib
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PSYCOPG_IMPL=c
WORKDIR /app
USER root
EXPOSE 8000
HEALTHCHECK --interval=20s --timeout=5s --start-period=20s CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health/', timeout=4)"
CMD ["python", "deploy/runtime.py"]
# Compare image roots without the verification worker's proc/sys mounts.
FROM runtime-build AS snapshot-check
RUN --network=none --mount=from=runtime-build,source=/,target=/__pamolive_previous,ro --mount=from=runtime-copy,source=/,target=/__pamolive_candidate,ro python -I -B -S /app/deploy/expat_snapshot.py /__pamolive_previous /__pamolive_candidate /usr/share/pamolive/expat4/snapshot.json

# Inherit the clean COPY configuration; carry only the successful comparison receipt.
FROM runtime-copy AS runtime
COPY --from=snapshot-check /usr/share/pamolive/expat4/snapshot.json /usr/share/pamolive/expat4/snapshot.json

FROM guacd-builder AS native-test-builder
COPY tests/fixtures/rdp_fixture.c /tmp/rdp_fixture.c
COPY tests/fixtures/winpr_jansson_regression.c /tmp/winpr_jansson_regression.c
COPY deploy/jansson_oracle_identity.py /tmp/jansson_oracle_identity.py
RUN mkdir -p /opt/pamolive-test && cc -O2 -Wall -Wextra -Werror -Wno-error=deprecated-declarations -pthread /tmp/rdp_fixture.c -o /opt/pamolive-test/rdp-fixture -Wl,-rpath,/opt/pamolive-freerdp/lib $(pkg-config --cflags --libs freerdp3 winpr3)

RUN cc -O2 -Wall -Wextra -Werror /tmp/winpr_jansson_regression.c -o /opt/pamolive-test/winpr-jansson-regression -Wl,-rpath,/opt/pamolive-freerdp/lib $(pkg-config --cflags --libs freerdp3 winpr3) -lm
RUN --network=none /opt/pamolive-test/winpr-jansson-regression > /opt/pamolive-test/winpr-jansson-regression.json && python /tmp/jansson_oracle_identity.py build /opt/pamolive-test/build-identity.json

# Isolated differential reference only. The old vulnerable library and executable
# are never copied into production or native-test. Only DATA leaves this target.
FROM native-test-builder AS json-reference-test
ARG CJSON_REFERENCE_VERSION=1.7.18-3.1+deb13u1
RUN apt-get update && apt-get install -y --no-install-recommends libcjson-dev=${CJSON_REFERENCE_VERSION} && rm -rf /var/lib/apt/lists/*
RUN --network=none cd /app && python -B -m deploy.debian_refresh_inventory --kerberos-backport --openssl-backport --root / --sdk --output /tmp/debian-refresh-sdk.json && rm /tmp/debian-refresh-sdk.json
COPY tests/fixtures/json_backend_reference.c /tmp/json_backend_reference.c
RUN cc -O2 -Wall -Wextra -Werror /tmp/json_backend_reference.c -o /tmp/json-backend-reference -Wl,-rpath,/opt/pamolive-freerdp/lib $(pkg-config --cflags --libs freerdp3 winpr3 jansson libcjson)
RUN --network=none /tmp/json-backend-reference > /json-reference.jsonl && python /tmp/jansson_oracle_identity.py reference /reference-identity.json

FROM runtime AS native-test
COPY --from=native-test-builder /opt/pamolive-test /opt/pamolive-test
RUN --network=none /opt/pamolive-test/winpr-jansson-regression > /opt/pamolive-test/winpr-jansson-runtime.json && python deploy/jansson_oracle_identity.py runtime /opt/pamolive-test/runtime-identity.json
COPY requirements-python-native-test-linux.lock /tmp/requirements-python-native-test-linux.lock
COPY --from=directory-builder /opt/python-inputs/native-test /opt/python-native-test-wheels
RUN --network=none python -m pip --isolated --disable-pip-version-check install --no-compile --no-cache-dir --no-index --find-links=/opt/python-native-test-wheels --only-binary=:all: --no-deps --require-hashes -r /tmp/requirements-python-native-test-linux.lock && python -m pip check && rm -r /opt/python-native-test-wheels

FROM scratch AS json-reference-data
COPY --from=json-reference-test /json-reference.jsonl /json-reference.jsonl
COPY --from=json-reference-test /reference-identity.json /reference-identity.json
COPY --from=native-test-builder /opt/pamolive-test/winpr-jansson-regression.json /winpr-jansson-build.json
COPY --from=native-test-builder /opt/pamolive-test/build-identity.json /build-identity.json
COPY --from=native-test /opt/pamolive-test/winpr-jansson-runtime.json /winpr-jansson-runtime.json
COPY --from=native-test /opt/pamolive-test/runtime-identity.json /runtime-identity.json

FROM runtime AS production
