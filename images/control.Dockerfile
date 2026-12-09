# Base images are pinned by multi-platform index digest, verified with
# `docker buildx imagetools inspect` on 2026-11-21 (node 24-bookworm-slim, rust 1.99.1-bookworm,
# debian bookworm-slim). Update tag and digest together, never the digest alone.
FROM node:24-bookworm-slim@sha256:dc26ae92c9fb15cf6b1d63e20f0944b2efe0f115b20e00be48fb23fceb061c54 AS front-build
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
RUN npm run build

FROM rust:1.99.1-bookworm@sha256:e6f2cff35d0f309acf8433b4f05878ed77092602c5065cc81801177da0bb3a9c AS rust-build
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

FROM debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc
LABEL ai-guard.image.recipe="images/control.Dockerfile"
RUN apt-get update \
    && apt-get install --yes --no-install-recommends ca-certificates libgcc-s1 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 1000 agent \
    && useradd --uid 1000 --gid 1000 --no-create-home --home-dir /tmp --shell /usr/sbin/nologin agent \
    && mkdir -p /app/front /app/policies /data /run/secrets /app/native-projections \
    && chown 1000:1000 /data /run/secrets /app/native-projections \
    && chmod 0700 /data /run/secrets /app/native-projections
COPY --from=rust-build /build/target/release/agentsandbox /usr/local/bin/agentsandbox
COPY --from=rust-build /build/target/release/ai-guard-audit-checkpoint /usr/local/bin/ai-guard-audit-checkpoint
COPY --from=rust-build /build/target/release/ai-guard-diagnose /usr/local/bin/ai-guard-diagnose
COPY --from=front-build /build/front/dist/ /app/front/
COPY policies/ /app/policies/
COPY LICENSE NOTICE /usr/share/licenses/ai-guard/
# Public assets must be readable by UID1000 even from a private checkout.
# Data and projected credentials retain their separate private modes.
RUN chmod -R a+rX /app/front /app/policies /usr/share/licenses/ai-guard
WORKDIR /app
USER 1000:1000
EXPOSE 8787 4000
ENTRYPOINT ["agentsandbox"]
CMD ["gateway"]
