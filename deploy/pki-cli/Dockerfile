# syntax=docker/dockerfile:1.7
# Copyright (C) 2025, Leo Galambos
# All rights reserved.
#
# Redistribution and use in source and binary forms, with or without modification,
# are permitted provided that the following conditions are met:
#
# 1. Redistributions of source code must retain the above copyright notice, this
#    list of conditions and the following disclaimer.
#
# 2. Redistributions in binary form must reproduce the above copyright notice,
#    this list of conditions and the following disclaimer in the documentation
#    and/or other materials provided with the distribution.
#
# 3. All advertising materials mentioning features or use of this software must
#    display the following acknowledgement:
#    This product includes software developed by the Egothor project.
#
# 4. Neither the name of the copyright holder nor the names of its contributors
#    may be used to endorse or promote products derived from this software without
#    specific prior written permission.
#
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
# ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
# WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
# DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR
# ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
# (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
# LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON
# ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
# (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
# SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

# Stateless execution environment for ZeroEcho commands and persistent local PKI.
ARG JDK_IMAGE=docker.io/library/eclipse-temurin:25-jdk
ARG JRE_IMAGE=docker.io/library/eclipse-temurin:25-jre

FROM ${JDK_IMAGE} AS build
WORKDIR /src
ARG ZEROECHO_BUILD_VERSION=0.0.0-LOCAL
COPY . .
RUN --mount=type=cache,target=/root/.gradle \
    chmod +x ./gradlew && \
    ./gradlew --no-daemon :app:installDist -PreleaseVersion="${ZEROECHO_BUILD_VERSION}"

FROM ${JRE_IMAGE} AS runtime-base
ARG ZEROECHO_BUILD_VERSION=0.0.0-LOCAL
ARG JRE_IMAGE
LABEL org.opencontainers.image.title="ZeroEcho PKI CLI" \
      org.opencontainers.image.description="ZeroEcho command-line PKI automation for local certificate authority, certificate request and issuance workflows. This product includes software developed by the Egothor project." \
      org.opencontainers.image.source="https://github.com/Egothor/ZeroEcho" \
      org.opencontainers.image.documentation="https://github.com/Egothor/ZeroEcho/blob/main/documentation/deployment/image-pki-cli.md" \
      org.opencontainers.image.url="https://www.egothor.org/ZeroEcho/" \
      org.opencontainers.image.vendor="Egothor project" \
      org.opencontainers.image.licenses="BSD-3-Clause" \
      org.opencontainers.image.version="${ZEROECHO_BUILD_VERSION}" \
      org.opencontainers.image.base.name="${JRE_IMAGE}"
COPY documentation/deployment/image-pki-cli.md /usr/share/doc/zeroecho/README.md
COPY LICENSE-binary.txt /opt/zeroecho/LICENSE-binary.txt
COPY deploy/pki-server/profiles/ /usr/share/zeroecho/profiles/
COPY deploy/pki-cli/entrypoint.py /usr/local/bin/zeroecho-pki-cli

RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends python3 ca-certificates; \
    rm -rf /var/lib/apt/lists/*; \
    chmod 0555 /usr/local/bin/zeroecho-pki-cli
ARG APP_UID=10001
ARG APP_GID=10001
RUN groupadd --gid "${APP_GID}" zeroecho && \
    useradd --uid "${APP_UID}" --gid "${APP_GID}" --home-dir /opt/zeroecho \
        --shell /usr/sbin/nologin --no-create-home zeroecho && \
    install -d -o "${APP_UID}" -g "${APP_GID}" -m 0700 /var/lib/zeroecho /var/lib/zeroecho/store-container \
        /var/lib/zeroecho/keyring /var/lib/zeroecho/artifacts /var/lib/zeroecho/audit && \
    install -d -m 0755 /work

ENV PATH="/opt/zeroecho/app/bin:${PATH}" \
    ZEROECHO_APP_HOME=/opt/zeroecho/app \
    ZEROECHO_PKI_STATE_DIR=/var/lib/zeroecho \
    ZEROECHO_PROFILES_DIR=/usr/share/zeroecho/profiles \
    HOME=/tmp
# The invoking engine can override this fallback with the caller's numeric UID/GID.
USER ${APP_UID}:${APP_GID}
WORKDIR /work
ENTRYPOINT ["/usr/local/bin/zeroecho-pki-cli"]
CMD ["--help"]

FROM runtime-base AS prebuilt
COPY context/app/ /opt/zeroecho/app/

FROM runtime-base AS runtime
COPY --from=build /src/app/build/install/app/ /opt/zeroecho/app/
