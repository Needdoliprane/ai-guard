# Base images are pinned by multi-platform index digest, verified with
# OCI index resolution on 2026-12-25:
# - node:24-trixie-slim (static frontend build only)
# - rust:1.99.1-trixie (Debian 13 glibc 2.41 matching distroless/cc-debian13)
# - gcr.io/distroless/cc-debian13:nonroot (M299-B2 zero-shell runtime: zero sh/bash/apt/curl/wget/nc/python3;
#   0C/0H fixable CVEs on Docker Scout; Kubernetes initContainers & probes use native `agentsandbox container-init` & HTTP/TCP)
# Update tag and digest together, never the digest alone.
FROM docker.io/library/node:24-trixie-slim@sha256:fc3d17e5f2086c620cceb5410af6a7b1e44e6e3079865fbd991101784c896fe6 AS front-build
WORKDIR /build/front
COPY front/package.json front/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY front/ ./
COPY --chown=0:0 --chmod=0644 front/public/ ./public/
ARG AI_GUARD_VERSION=""
ARG AI_GUARD_BUILD_ID=""
ARG AI_GUARD_BUILD_REVISION=""
ENV AI_GUARD_VERSION=${AI_GUARD_VERSION} \
    AI_GUARD_BUILD_ID=${AI_GUARD_BUILD_ID} \
    AI_GUARD_BUILD_REVISION=${AI_GUARD_BUILD_REVISION}
RUN umask 022 && npm run build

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
RUN cargo build --jobs "$CARGO_BUILD_JOBS" --release --locked --bin agentsandbox --bin ai-guard-audit-checkpoint --bin ai-guard-diagnose \
    && mkdir -p /rootfs/app/front /rootfs/app/policies /rootfs/usr/share/licenses/ai-guard \
                /rootfs/data /rootfs/run/secrets /rootfs/app/native-projections /rootfs/etc \
    && chown 0:0 /rootfs/app /rootfs/app/front /rootfs/app/policies /rootfs/usr /rootfs/usr/share /rootfs/usr/share/licenses /rootfs/usr/share/licenses/ai-guard /rootfs/run /rootfs/etc \
    && chmod 0755 /rootfs/app /rootfs/app/front /rootfs/app/policies /rootfs/usr /rootfs/usr/share /rootfs/usr/share/licenses /rootfs/usr/share/licenses/ai-guard /rootfs/run /rootfs/etc \
    && chown 1000:1000 /rootfs/data /rootfs/run/secrets /rootfs/app/native-projections \
    && chmod 0700 /rootfs/data /rootfs/run/secrets /rootfs/app/native-projections \
    && printf 'root:x:0:0:root:/root:/sbin/nologin\nnobody:x:65534:65534:nobody:/nonexistent:/sbin/nologin\nnonroot:x:65532:65532:nonroot:/home/nonroot:/sbin/nologin\nagent:x:1000:1000:agent:/tmp:/sbin/nologin\n' > /rootfs/etc/passwd \
    && printf 'root:x:0:\nnogroup:x:65534:\nnonroot:x:65532:\nagent:x:1000:\n' > /rootfs/etc/group \
    && chmod 0644 /rootfs/etc/passwd /rootfs/etc/group

FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd
LABEL ai-guard.image.recipe="images/control.Dockerfile"
ARG CVE_BASE_REFRESH=0
COPY --from=rust-build /rootfs/ /
COPY --from=rust-build --chown=0:0 --chmod=0555 /build/target/release/agentsandbox /usr/local/bin/agentsandbox
COPY --from=rust-build --chown=0:0 --chmod=0555 /build/target/release/ai-guard-audit-checkpoint /usr/local/bin/ai-guard-audit-checkpoint
COPY --from=rust-build --chown=0:0 --chmod=0555 /build/target/release/ai-guard-diagnose /usr/local/bin/ai-guard-diagnose
# Public assets must be readable by UID1000 even from a private checkout or rootless Podman vfs build.
# Data and projected credentials retain their separate private modes.
COPY --from=front-build --chown=0:0 /build/front/dist/ /app/front/
COPY --chown=0:0 --chmod=0444 policies/ /app/policies/
COPY --chown=0:0 --chmod=0444 LICENSE NOTICE /usr/share/licenses/ai-guard/
WORKDIR /app
USER 1000:1000
EXPOSE 8787 4000
ENTRYPOINT ["/usr/local/bin/agentsandbox"]
CMD ["gateway"]
