# Portable, reproducible multi-stage Unleash worker/runtime image fetched
# directly from GitHub by pinned commit SHA (zero hardcoded local paths).
#
# Nominal build (default — fetches pinned audited SHA directly from GitHub):
#   docker build -f images/unleash-worker.Dockerfile \
#     -t agentsandbox-unleash-worker:307c3350 .
#
# Air-gap / offline override (verified by mandatory SHA-256 checksum):
#   docker build -f images/unleash-worker.Dockerfile \
#     --build-arg UNLEASH_ARCHIVE_URL=https://mirror.internal/unleash-307c3350.tar.gz \
#     --build-arg UNLEASH_ARCHIVE_SHA256=<64-hex-sha256> \
#     -t agentsandbox-unleash-worker:307c3350 .

FROM rust:1.99.1-bookworm@sha256:e6f2cff35d0f309acf8433b4f05878ed77092602c5065cc81801177da0bb3a9c AS unleash-fetch
ARG UNLEASH_GIT_REPO="https://github.com/ovpt-production/unleash.git"
ARG UNLEASH_GIT_REF="307c3350a534b8fe42641b2a8519748ac5aa90e2"
ARG UNLEASH_ARCHIVE_URL=""
ARG UNLEASH_ARCHIVE_SHA256=""

WORKDIR /src
RUN set -eux; \
    mkdir -p /src/unleash; \
    if [ -n "$UNLEASH_ARCHIVE_URL" ]; then \
      test -n "$UNLEASH_ARCHIVE_SHA256" || { echo "UNLEASH_ARCHIVE_SHA256 is required with UNLEASH_ARCHIVE_URL" >&2; exit 1; }; \
      printf '%s' "$UNLEASH_ARCHIVE_SHA256" | grep -Eq '^[0-9a-f]{64}$'; \
      curl -fsSL --proto '=https' --tlsv1.2 "$UNLEASH_ARCHIVE_URL" -o /tmp/unleash.tar.gz; \
      printf '%s  /tmp/unleash.tar.gz\n' "$UNLEASH_ARCHIVE_SHA256" | sha256sum -c -; \
      tar -xzf /tmp/unleash.tar.gz --strip-components=1 -C /src/unleash; \
      rm -f /tmp/unleash.tar.gz; \
      printf '%s\n' "archive-sha256:${UNLEASH_ARCHIVE_SHA256}" > /src/UNLEASH_BUILD_REVISION; \
    else \
      printf '%s' "$UNLEASH_GIT_REF" | grep -Eq '^[0-9a-f]{40}$' || { echo "UNLEASH_GIT_REF must be a full 40-char pinned commit SHA" >&2; exit 1; }; \
      git -C /src/unleash init -q; \
      git -C /src/unleash remote add origin "$UNLEASH_GIT_REPO"; \
      git -C /src/unleash fetch --depth 1 origin "$UNLEASH_GIT_REF"; \
      git -C /src/unleash checkout --detach -q FETCH_HEAD; \
      ACTUAL_SHA="$(git -C /src/unleash rev-parse HEAD)"; \
      test "$ACTUAL_SHA" = "$UNLEASH_GIT_REF" || { echo "SHA mismatch: expected $UNLEASH_GIT_REF got $ACTUAL_SHA" >&2; exit 1; }; \
      rm -rf /src/unleash/.git; \
      printf '%s\n' "$ACTUAL_SHA" > /src/UNLEASH_BUILD_REVISION; \
    fi

FROM rust:1.99.1-bookworm@sha256:e6f2cff35d0f309acf8433b4f05878ed77092602c5065cc81801177da0bb3a9c AS unleash-build
ARG CARGO_BUILD_JOBS=2
ARG CARGO_PROFILE_RELEASE_LTO=off
ENV CARGO_PROFILE_RELEASE_LTO=${CARGO_PROFILE_RELEASE_LTO}

COPY --from=unleash-fetch /src/unleash /src/unleash
COPY --from=unleash-fetch /src/UNLEASH_BUILD_REVISION /src/UNLEASH_BUILD_REVISION

WORKDIR /src/unleash
RUN cargo build --jobs "$CARGO_BUILD_JOBS" --release --locked \
      --bin unleash \
      --bin unleashd \
      --bin unleash-process-host

# Build the headless GuardPort v1.1 runner with `--locked` against the committed
# Cargo.lock and the GitHub-fetched unleash-guard-adapter / unleash-action-broker crates.
COPY images/unleash-guard-runner /src/unleash-guard-runner
WORKDIR /src/unleash-guard-runner
RUN cargo build --jobs "$CARGO_BUILD_JOBS" --release --locked

FROM debian:12.15-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
ARG UNLEASH_GIT_REPO="https://github.com/ovpt-production/unleash.git"
ARG UNLEASH_GIT_REF="307c3350a534b8fe42641b2a8519748ac5aa90e2"

LABEL ai-guard.image.recipe="images/unleash-worker.Dockerfile" \
      ai-guard.unleash.git-repo="${UNLEASH_GIT_REPO}" \
      ai-guard.unleash.git-ref="${UNLEASH_GIT_REF}" \
      org.opencontainers.image.source="${UNLEASH_GIT_REPO}" \
      org.opencontainers.image.revision="${UNLEASH_GIT_REF}"

ARG DEBIAN_SEC_EPOCH=20261221-CVE-2026-150246
RUN DEBIAN_FRONTEND=noninteractive apt-get --error-on=any update \
    && DEBIAN_FRONTEND=noninteractive apt-get upgrade --yes \
    && DEBIAN_FRONTEND=noninteractive apt-get install --yes --no-install-recommends ca-certificates libgcc-s1 tar gzip coreutils \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 1000 agent \
    && useradd --uid 1000 --gid 1000 --no-create-home --home-dir /tmp --shell /usr/sbin/nologin agent \
    && mkdir -p /workspace /run/guard-creds /run/ai-guard-ca /usr/share/unleash /usr/share/licenses/ai-guard /usr/share/licenses/unleash \
    && chown 1000:1000 /workspace \
    && chmod 0755 /workspace /run/guard-creds /run/ai-guard-ca /usr/share/unleash

# bsdutils carries a Debian epoch that the other util-linux binaries lack.
RUN set -eu; \
    check_minimum() { \
      installed="$(dpkg-query -W -f='${Version}' "$1")"; \
      dpkg --compare-versions "$installed" ge "$2" || { echo "$1: $installed < $2" >&2; exit 1; }; \
    }; \
    check_minimum bsdutils '1:2.38.1-5+deb12u4'; \
    for pkg in libblkid1 libmount1 libsmartcols1 libuuid1 mount util-linux util-linux-extra; do \
      check_minimum "$pkg" '2.38.1-5+deb12u4'; \
    done; \
    for pkg in libc-bin libc6; do check_minimum "$pkg" '2.36-9+deb12u15'; done; \
    for pkg in libpam-modules libpam-modules-bin libpam-runtime libpam0g; do \
      check_minimum "$pkg" '1.5.2-6+deb12u3'; \
    done; \
    check_minimum libzstd1 '1.5.4+dfsg2-5+deb12u1'; \
    for pkg in login passwd; do check_minimum "$pkg" '1:4.13.1+dfsg1-0+deb12u1'; done; \
    check_minimum zlib1g '1:1.2.13.dfsg-1+deb12u1'

COPY --from=unleash-build --chown=0:0 --chmod=0555 /src/unleash/target/release/unleash /usr/local/bin/unleash
COPY --from=unleash-build --chown=0:0 --chmod=0555 /src/unleash/target/release/unleashd /usr/local/bin/unleashd
COPY --from=unleash-build --chown=0:0 --chmod=0555 /src/unleash/target/release/unleash-process-host /usr/local/bin/unleash-process-host
COPY --from=unleash-build --chown=0:0 --chmod=0555 /src/unleash-guard-runner/target/release/unleash-guard-runner /usr/local/bin/unleash-guard-runner
COPY --from=unleash-build --chown=0:0 --chmod=0444 /src/UNLEASH_BUILD_REVISION /usr/share/unleash/BUILD-REVISION
COPY --from=unleash-build --chown=0:0 --chmod=0444 /src/unleash/LICENSE /usr/share/licenses/unleash/LICENSE
COPY --chown=0:0 --chmod=0444 LICENSE NOTICE /usr/share/licenses/ai-guard/

ENV HOME=/tmp \
    LANG=C.UTF-8 \
    PATH=/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
WORKDIR /workspace
USER 1000:1000
CMD ["sleep", "infinity"]
