FROM python:3.12.16-slim-trixie@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b AS materials
RUN test "$(dpkg --print-architecture)" = amd64 \
  && test -s /usr/share/keyrings/debian-archive-keyring.pgp \
  && printf 'Types: deb-src\nURIs: http://deb.debian.org/debian\nSuites: trixie\nComponents: main\nSigned-By: /usr/share/keyrings/debian-archive-keyring.pgp\n' > /etc/apt/sources.list.d/pamolive-gcc-source.sources \
  && apt-get update \
  && apt-get install -y --no-install-recommends autoconf2.69 dpkg-dev make patch patchutils quilt \
  && mkdir -m 0755 /materials \
  && install -d -m 0755 -o 65534 -g 65534 /source-output \
  && cd /materials \
  && apt-get source --download-only gcc-14=14.2.0-19 \
  && rm -rf /var/lib/apt/lists/*

FROM materials AS source-verified
COPY --chown=0:0 --chmod=0444 \
  qualification/gcc_102010/source_backport.py \
  qualification/gcc_102010/debian-source.sha256 \
  qualification/gcc_102010/debian-pbds-erase-if.diff \
  /opt/gcc-source/
USER 65534:65534
RUN --network=none python -I -B /opt/gcc-source/source_backport.py /materials

FROM source-verified AS source-package
RUN --network=none python -I -B /opt/gcc-source/source_backport.py /materials /source-output

FROM scratch AS source-export
COPY --from=source-package /source-output/gcc-14_14.2.0-19+pamolive1.dsc /
COPY --from=source-package /source-output/gcc-14_14.2.0-19+pamolive1.debian.tar.xz /

# Separate laboratory input: the original tarball is authenticated through the
# signed Trixie APT index and checked by source_backport.py against its SHA-256.
FROM scratch AS binary-candidate-input-export
COPY --from=source-package /source-output/gcc-14_14.2.0-19+pamolive1.dsc /
COPY --from=source-package /source-output/gcc-14_14.2.0-19+pamolive1.debian.tar.xz /
COPY --from=materials /materials/gcc-14_14.2.0.orig.tar.gz /
