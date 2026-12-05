FROM python:3.12.16-slim-trixie@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b

ENV DEBIAN_FRONTEND=noninteractive
RUN test "$(dpkg --print-architecture)" = amd64 \
  && test -s /usr/share/keyrings/debian-archive-keyring.pgp \
  && printf 'Types: deb-src\nURIs: http://deb.debian.org/debian\nSuites: trixie\nComponents: main\nSigned-By: /usr/share/keyrings/debian-archive-keyring.pgp\n' > /etc/apt/sources.list.d/pamolive-gcc-source.sources \
  && apt-get -o APT::Update::Error-Mode=any update \
  && apt-get install -y --no-install-recommends --no-remove build-essential dpkg-dev fakeroot ca-certificates \
  && apt-get build-dep -y --arch-only --no-install-recommends 'gcc-14=14.2.0-19' \
  && install -d -m 0755 /opt/pamolive-gcc-candidate \
  && apt-cache policy gcc-14 > /opt/pamolive-gcc-candidate/apt-policy.txt \
  && dpkg-query -W -f='${binary:Package}\t${Version}\n' > /opt/pamolive-gcc-candidate/installed-packages.tsv \
  && rm -rf /var/lib/apt/lists/*

COPY --chown=0:0 --chmod=0555 qualification/gcc_102010/standard-runner-candidate-inner.sh /opt/pamolive-gcc-candidate/build.sh
WORKDIR /work
USER 1001:1001
