# Base images are pinned by multi-platform index digest, verified with
# `docker buildx imagetools inspect` on 2026-12-10 (node 24-trixie-slim,
# rust 1.99.1-trixie, debian trixie-slim). Update tag and digest together,
# never the digest alone.
# Runtime stays on Debian 13 (trixie-slim) with `apt-get upgrade` rather than
# distroless because Kubernetes gateway initContainers (`mkprivate`,
# `setup-prepare`) and E2E recovery harnesses require `/bin/sh` and coreutils.
FROM docker.io/library/node:24-trixie-slim@sha256:dba4ec110a0d6a2f5c030319586a231e634325e344b80577e25f9cbf303aa6f7 AS front-build
WORKDIR /build/front
COPY front/package.json front/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY front/ ./
ARG AI_GUARD_VERSION=""
ARG AI_GUARD_BUILD_ID=""
ARG AI_GUARD_BUILD_REVISION=""
ENV AI_GUARD_VERSION=${AI_GUARD_VERSION} \
    AI_GUARD_BUILD_ID=${AI_GUARD_BUILD_ID} \
    AI_GUARD_BUILD_REVISION=${AI_GUARD_BUILD_REVISION}
# Set public modes in the producing layer. Rootless Podman cannot reliably
# chmod copied files in a later layer.
RUN npm run build && chmod -R a+rX dist

FROM docker.io/library/rust:1.99.1-trixie@sha256:8a4e90c7946b74626488b1446f712c0fe0ed1a596cbd3d871684bc9c5433ae07 AS rust-build
WORKDIR /build
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY src/ ./src/
COPY schema/ ./schema/
ARG AI_GUARD_VERSION=""
ARG AI_GUARD_BUILD_ID=""
ARG AI_GUARD_BUILD_REVISION=""
ENV AI_GUARD_VERSION=${AI_GUARD_VERSION} \
    AI_GUARD_BUILD_ID=${AI_GUARD_BUILD_ID} \
    AI_GUARD_BUILD_REVISION=${AI_GUARD_BUILD_REVISION}
# Bound the Rust compiler concurrency to 1 job by default on local build VMs
# (e.g. 8 GiB 0-swap Podman Machine) and disable ThinLTO by default inside
# container builds so `agentsandbox build` stays within RAM and finishes well
# inside its 30-minute safety bound (override with --build-arg CARGO_BUILD_JOBS=4
# or CARGO_PROFILE_RELEASE_LTO=thin on larger CI runners).
ARG CARGO_BUILD_JOBS=1
ARG CARGO_PROFILE_RELEASE_LTO=off
ENV CARGO_PROFILE_RELEASE_LTO=${CARGO_PROFILE_RELEASE_LTO}
RUN cargo build --jobs "$CARGO_BUILD_JOBS" --release --locked --bin agentsandbox --bin ai-guard-audit-checkpoint --bin ai-guard-diagnose

FROM docker.io/library/debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
LABEL ai-guard.image.recipe="images/control.Dockerfile"
RUN DEBIAN_FRONTEND=noninteractive apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get upgrade --yes \
    && DEBIAN_FRONTEND=noninteractive apt-get install --yes --no-install-recommends ca-certificates libgcc-s1 \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 1000 agent \
    && useradd --uid 1000 --gid 1000 --no-create-home --home-dir /tmp --shell /usr/sbin/nologin agent \
    && mkdir -p /app/front /app/policies /usr/share/licenses/ai-guard /data /run/secrets /app/native-projections \
    && chmod 0755 /app /app/front /app/policies /usr/share/licenses/ai-guard \
    && chown 1000:1000 /data /run/secrets /app/native-projections \
    && chmod 0700 /data /run/secrets /app/native-projections
COPY --from=rust-build --chown=0:0 --chmod=0555 /build/target/release/agentsandbox /usr/local/bin/agentsandbox
COPY --from=rust-build --chown=0:0 --chmod=0555 /build/target/release/ai-guard-audit-checkpoint /usr/local/bin/ai-guard-audit-checkpoint
COPY --from=rust-build --chown=0:0 --chmod=0555 /build/target/release/ai-guard-diagnose /usr/local/bin/ai-guard-diagnose
# Public assets must be readable by UID1000 even from a private checkout or rootless Podman vfs build.
# Data and projected credentials retain their separate private modes.
COPY --from=front-build --chown=0:0 /build/front/dist/ /app/front/
COPY --chown=0:0 --chmod=0444 policies/default.json /app/policies/
COPY --chown=0:0 --chmod=0444 LICENSE NOTICE /usr/share/licenses/ai-guard/
WORKDIR /app
USER 1000:1000
EXPOSE 8787 4000
ENTRYPOINT ["agentsandbox"]
CMD ["gateway"]
