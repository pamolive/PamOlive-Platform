# syntax=docker/dockerfile:1
FROM python:3.12.16-slim-trixie@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b AS apt-download
COPY binaries/*.deb /candidate/
RUN test "$(dpkg --print-architecture)" = amd64 \
 && mkdir -p /opt/pamolive-gcc-closure/apt-cache/partial \
 && apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Dir::Cache::archives=/opt/pamolive-gcc-closure/apt-cache install -y --download-only --no-install-recommends --no-remove /candidate/*.deb

FROM python:3.12.16-slim-trixie@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b AS isolated-install
COPY --from=apt-download /var/lib/apt/lists/ /var/lib/apt/lists/
COPY --from=apt-download /opt/pamolive-gcc-closure/apt-cache/ /opt/pamolive-gcc-closure/apt-cache/
COPY binaries/*.deb /candidate/
RUN --network=none test "$(dpkg --print-architecture)" = amd64 \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Dir::Cache::archives=/opt/pamolive-gcc-closure/apt-cache install -y --no-download --no-install-recommends --no-remove /candidate/*.deb \
 && test -z "$(dpkg --audit)" \
 && apt-get check
