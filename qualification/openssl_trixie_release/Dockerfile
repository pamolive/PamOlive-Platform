FROM python:3.12.16-slim-trixie@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b AS materials
COPY --chmod=0444 qualification/openssl_trixie_release/qualification.py qualification/openssl_trixie_release/materials.lock /opt/qualification/
RUN test "$(dpkg --print-architecture)" = amd64 \
    && install -d -m 0755 /materials \
    && python -I -B /opt/qualification/qualification.py acquire

FROM python:3.12.16-slim-trixie@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b AS stock
COPY --from=materials /opt/qualification/ /opt/qualification/
COPY --chmod=0444 qualification/openssl_trixie_backport/check.py /opt/qualification/
COPY --chmod=0444 deploy/krb5-remediation/abi_data.py deploy/krb5-remediation/bounded_io.py deploy/krb5-remediation/common.py deploy/krb5-remediation/legacy_inventory.py deploy/krb5-remediation/source_model.py /opt/qualification/
ENV DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8
RUN --network=none --mount=from=materials,source=/materials,target=/materials,ro \
    python -I -B /opt/qualification/qualification.py install-stock \
    && install -d -m 0755 -o 65534 -g 65534 /work /evidence \
    && test -z "$(dpkg --audit)"
USER 65534:65534
RUN --network=none python -I -B /opt/qualification/qualification.py observe-stock

FROM stock AS packages
ENV HOME=/work DEB_BUILD_OPTIONS=parallel=2 QUILT_PATCHES=debian/patches QUILT_PATCH_OPTS=--fuzz=0
RUN --network=none --mount=from=materials,source=/materials,target=/materials,ro \
    python -I -B /opt/qualification/qualification.py build

FROM stock AS release
USER root
COPY --from=packages /evidence/ /evidence/
RUN --network=none dpkg --install /evidence/*.deb && test -z "$(dpkg --audit)"
USER 65534:65534
RUN --network=none python -I -B /opt/qualification/qualification.py observe-release

FROM scratch AS openssl-release-evidence
COPY --from=release /evidence/ /
