FROM python:3.12.16-slim-trixie@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b AS materials
COPY qualification/gcc_102010/probe.py /opt/gcc-probe/probe.py
RUN python -I -B /opt/gcc-probe/probe.py acquire /materials

FROM python:3.12.16-slim-trixie@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b AS reproduce
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends g++-14=14.2.0-19 libasan8=14.2.0-19 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=materials /materials /materials
COPY qualification/gcc_102010/probe.py qualification/gcc_102010/upstream_test.cc /opt/gcc-probe/
RUN chmod 0755 /materials && chmod 0444 /materials/*.deb
USER 65534:65534
RUN --network=none python -I -B /opt/gcc-probe/probe.py reproduce /materials
