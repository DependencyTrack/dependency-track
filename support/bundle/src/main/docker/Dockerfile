# This file is part of Dependency-Track.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) OWASP Foundation. All Rights Reserved.

# Bundled image with PostgreSQL, API server, and frontend in a single container.
# NOT FOR PRODUCTION USE. Intended for demos, local evaluation, and integration tests (e.g. Testcontainers).
#
# Build context: the apiserver module directory (same artifacts as the apiserver image).
# Additional named build context "bundle": support/bundle/src/main/docker
#
#   docker build \
#     -f support/bundle/src/main/docker/Dockerfile \
#     --build-context bundle=support/bundle/src/main/docker \
#     apiserver

ARG COMMIT_SHA=unknown
ARG APP_VERSION=0.0.0
ARG FRONTEND_IMAGE=ghcr.io/dependencytrack/frontend:5-snapshot
ARG POSTGRES_VERSION=18.7
ARG POSTGRES_SHA256=441dfae4280cae3e0425e5f876f80559fb0731c140f1aae22b3e5a54d0411bfd
ARG UID=1000
ARG GID=1000

FROM ${FRONTEND_IMAGE} AS frontend

FROM eclipse-temurin:25.0.5_8-jdk-alpine@sha256:c7c3d0bdf7f2bbc5a05a6712ed334d198360105634ea9adf76fca94f381b1e3f AS jre-build

WORKDIR /work

COPY --chmod=755 ./src/main/docker/create-jre.sh ./
COPY ./target/lib/ ./target/lib-internal/ ./lib/
COPY ./target/dependency-track-apiserver.jar ./

RUN ./create-jre.sh -i ./dependency-track-apiserver.jar -o ./jre

# PostgreSQL is built from source because Alpine's package links against
# libldap, which pulls in Cyrus SASL (BSD-4-Clause, not OSI-approved).
# The build disables every optional dependency, leaving only musl.
FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS postgres-build

ARG POSTGRES_VERSION
ARG POSTGRES_SHA256

RUN apk add --no-cache bison build-base flex linux-headers perl

WORKDIR /work

RUN wget -q -O postgresql.tar.bz2 \
        "https://ftp.postgresql.org/pub/source/v${POSTGRES_VERSION}/postgresql-${POSTGRES_VERSION}.tar.bz2" \
    && echo "${POSTGRES_SHA256}  postgresql.tar.bz2" | sha256sum -c - \
    && tar -xjf postgresql.tar.bz2 \
    && cd "postgresql-${POSTGRES_VERSION}" \
    && ./configure \
        --prefix=/opt/postgresql \
        --without-icu \
        --without-ldap \
        --without-libcurl \
        --without-liburing \
        --without-libxml \
        --without-llvm \
        --without-lz4 \
        --without-openssl \
        --without-readline \
        --without-zlib \
        --without-zstd \
    && make -j"$(nproc)" -s \
    && make -s install-strip \
    # The schema requires pg_trgm. No other contrib module is needed.
    && make -C contrib/pg_trgm -s install \
    && find /opt/postgresql/lib -name 'pg_trgm.so' -exec strip --strip-unneeded {} + \
    && rm -rf /opt/postgresql/include /opt/postgresql/lib/pgxs /opt/postgresql/lib/*.a

FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf

ARG COMMIT_SHA
ARG APP_VERSION
ARG UID
ARG GID

ENV TZ=Etc/UTC \
    LANG=C.UTF-8 \
    JAVA_HOME=/opt/java/openjdk \
    PATH="/opt/postgresql/bin:/opt/java/openjdk/bin:${PATH}" \
    HOME=/data \
    PGDATA=/data/postgres \
    # Tuned for small footprint and fast startup, not throughput.
    # -XX:-UseBASE64Intrinsics mitigates CVE-2026-114938, see apiserver Dockerfile.
    JAVA_OPTIONS="-Xmx512m -Xss512k -XX:+UseSerialGC -XX:TieredStopAtLevel=1 -XX:ReservedCodeCacheSize=64m -XX:+UseCompactObjectHeaders -XX:+ExitOnOutOfMemoryError -XX:-UseBASE64Intrinsics" \
    EXTRA_JAVA_OPTIONS="" \
    DT_DATASOURCE_URL="jdbc:postgresql://127.0.0.1:5432/dtrack" \
    DT_DATASOURCE_USERNAME="dtrack" \
    DT_DATASOURCE_PASSWORD="dtrack" \
    DT_DATASOURCE_POOL_MAX_SIZE="10" \
    DT_DATASOURCE_POOL_MIN_IDLE="1" \
    DT_MANAGEMENT_HOST="127.0.0.1" \
    DT_TELEMETRY_SUBMISSION_DEFAULT_ENABLED="false" \
    DEFAULT_TEMPLATES_OVERRIDE_ENABLED=false \
    DEFAULT_TEMPLATES_OVERRIDE_BASE_DIRECTORY=/data

RUN apk add --no-cache gcompat nginx tini \
    && addgroup -S -g ${GID} dtrack \
    && adduser -S -D -G dtrack -H -h /data -g "dtrack user" -s /bin/false -u ${UID} dtrack \
    && mkdir -p /data /opt/owasp/dependency-track/lib-external \
    && chown -R dtrack:0 /data \
    && chmod -R g=u /data

COPY --from=jre-build /work/jre ${JAVA_HOME}
COPY --from=postgres-build /opt/postgresql /opt/postgresql
COPY ./target/lib/ /opt/owasp/dependency-track/lib/
COPY ./target/lib-internal/ /opt/owasp/dependency-track/lib/
COPY ./target/dependency-track-apiserver.jar /opt/owasp/dependency-track/
COPY --from=frontend /opt/owasp/dependency-track-frontend /opt/owasp/dependency-track-frontend
COPY --from=bundle nginx.conf /etc/dtrack-bundle/nginx.conf
COPY --from=bundle --chmod=755 entrypoint.sh /usr/local/bin/dtrack-bundle-entrypoint

WORKDIR /data
USER ${UID}:0

ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/dtrack-bundle-entrypoint"]

# Frontend and API (/api) on a single port, so the frontend works behind any port mapping.
EXPOSE 8080

HEALTHCHECK --interval=10s --start-period=120s --timeout=5s CMD [ \
    "/bin/sh", "-c", \
    "wget -q -Y off -T 3 -O /dev/null http://127.0.0.1:8080/api/version" \
]

LABEL \
    org.opencontainers.image.vendor="OWASP" \
    org.opencontainers.image.title="Dependency-Track Bundle (NOT FOR PRODUCTION USE)" \
    org.opencontainers.image.description="Dependency-Track API server, frontend, and PostgreSQL in a single container. NOT FOR PRODUCTION USE: intended for demos, evaluation, and integration testing only." \
    org.opencontainers.image.version="${APP_VERSION}" \
    org.opencontainers.image.url="https://dependencytrack.org/" \
    org.opencontainers.image.documentation="https://github.com/DependencyTrack/dependency-track/tree/main/support/bundle" \
    org.opencontainers.image.source="https://github.com/DependencyTrack/dependency-track" \
    org.opencontainers.image.revision="${COMMIT_SHA}" \
    org.opencontainers.image.licenses="Apache-2.0" \
    org.opencontainers.image.authors="The Dependency-Track Authors"
