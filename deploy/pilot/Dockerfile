# The pilot verifier's own image: the verifier and the cunho library it uses, and nothing of the demo. No SoftHSM,
# no development PKI builder, no demo service, no tests: a pilot's keys are wrapped under the node key
# (src/cunho_verifier/custody.py). The library's issuer code comes with it and has no key or configuration here.
# The lock is the one the demo image uses, so the PKCS#11 package is installed and never loaded.
# The base image is pinned by digest and every Python package by version and hash (deploy/requirements.txt).
# Built by deploy/pilot/common.sh from a clean export of a release tag:
#   docker build -f deploy/pilot/Dockerfile -t cunho-verifier-pilot:<tag> .
FROM python:3.13-slim@sha256:e48f59cdba69a3cbd9ed2cf0f348d90d45a8d350d98134cf1070bc106ee9ed90
# (Its group is 10001 too: a system group would take the first free number, 999, which on the host is
# systemd-journal, and the data's files would show that group there.)
RUN groupadd --system --gid 10001 cunho \
 && useradd --system --uid 10001 --gid 10001 --no-create-home --home-dir /nonexistent cunho \
 && mkdir -p /data /parties && chown cunho:cunho /data /parties
# Only what the lock names, as built wheels: a release made after the lock was written cannot enter the image, a
# download that differs from the locked file stops the build, and nothing is built or run from a source archive.
COPY deploy/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --require-hashes --only-binary :all: -r /tmp/requirements.txt && rm /tmp/requirements.txt
WORKDIR /app
# Run from source (PYTHONPATH below), so no build tool is fetched to package it.
COPY src/cunho ./src/cunho
COPY src/cunho_verifier ./src/cunho_verifier
ENV PYTHONPATH=/app/src PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER cunho
