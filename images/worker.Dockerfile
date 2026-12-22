# Base images are pinned by multi-platform index digest, verified with
# `docker buildx imagetools inspect` on 2026-12-21 (node 24.24.0-trixie-slim)
# and 2026-12-10 (rust 1.99.1-trixie). Update tag and digest together,
# never the digest alone.
FROM docker.io/library/rust:1.99.1-trixie@sha256:8a4e90c7946b74626488b1446f712c0fe0ed1a596cbd3d871684bc9c5433ae07 AS rust-toolchain

FROM rust-toolchain AS provider-build
WORKDIR /build
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY src/ ./src/
COPY schema/ ./schema/
ARG AI_GUARD_VERSION=""
ARG AI_GUARD_BUILD_ID=""
ARG AI_GUARD_BUILD_REVISION=""
ARG CLAUDE_CODE_VERSION=""
ARG CARGO_PROFILE_RELEASE_LTO=off
ENV AI_GUARD_VERSION=${AI_GUARD_VERSION} \
    AI_GUARD_BUILD_ID=${AI_GUARD_BUILD_ID} \
    AI_GUARD_BUILD_REVISION=${AI_GUARD_BUILD_REVISION} \
    AI_GUARD_WORKER_CLAUDE_VERSION=${CLAUDE_CODE_VERSION} \
    CARGO_PROFILE_RELEASE_LTO=${CARGO_PROFILE_RELEASE_LTO}
RUN cargo build --release --locked --bin ai-guard-provider --bin ai-guard-relay --bin ai-guard-activity

# npm 11.21.3 bundles tar 7.5.22. Apply the compatible fix for CVE-2026-140242
# before installing providers and in the runtime. Revisit on the next Node pin.
FROM docker.io/library/node:24.24.0-trixie-slim@sha256:fc3d17e5f2086c620cceb5410af6a7b1e44e6e3079865fbd991101784c896fe6 AS node-base
FROM node-base AS npm-tar
USER node
WORKDIR /tmp
RUN npm pack --ignore-scripts --loglevel=error --fetch-retries=1 tar@7.5.24 \
    && echo 'b68fcec6e0a4e4379538d7238ce0d3eda7a846ae4d20f3e57cf734b4d30bfb02e59dfeaee41709cfded4ba4bf7a53de3ce8ae416151ebf296402206bf99995db  tar-7.5.24.tgz' | sha512sum -c - \
    && tar -xzf tar-7.5.24.tgz

FROM node-base AS worker-node
RUN cd /usr/local/lib/node_modules/npm \
    && test "$(node -p "require('./package.json').dependencies.tar")" = '^7.5.22' \
    && test "$(node -p "require('./node_modules/tar/package.json').version")" = 7.5.22 \
    && rm -rf node_modules/tar
COPY --from=npm-tar --chown=0:0 /tmp/package/ /usr/local/lib/node_modules/npm/node_modules/tar/
RUN cd /usr/local/lib/node_modules/npm \
    && test "$(node -p "require('./node_modules/tar/package.json').version")" = 7.5.24 \
    && node -e "require('tar')" \
    && npm --version

# Install optional npm provider CLIs in an isolated stage without lifecycle
# scripts and without any trusted worker helpers or managed hook templates.
FROM worker-node AS provider-npm
ARG CODEX_VERSION=""
ARG CLAUDE_CODE_VERSION=""
ARG CLAUDE_ACTIVITY_PROFILE=""
ENV NPM_CONFIG_UPDATE_NOTIFIER=false \
    NPM_CONFIG_AUDIT=false \
    NPM_CONFIG_FUND=false
COPY --from=provider-build /build/target/release/ai-guard-provider /usr/local/bin/ai-guard-provider
RUN mkdir -p /opt/ai-guard-providers/bin /opt/ai-guard-providers/lib \
    && if [ -n "$CLAUDE_CODE_VERSION" ]; then \
      /usr/local/bin/ai-guard-provider check-claude-image-profile "$CLAUDE_CODE_VERSION" "$CLAUDE_ACTIVITY_PROFILE" \
      && printf '%s' "$CLAUDE_CODE_VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$'; \
    fi \
    && if [ -n "$CODEX_VERSION" ]; then \
      printf '%s' "$CODEX_VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$' \
      && npm install --global --prefix /opt/ai-guard-providers --ignore-scripts --omit=dev --no-audit --no-fund "@openai/codex@$CODEX_VERSION"; \
    fi \
    && if [ -n "$CLAUDE_CODE_VERSION" ]; then \
      npm install --global --prefix /opt/ai-guard-providers --ignore-scripts --omit=dev --no-audit --no-fund "@anthropic-ai/claude-code@$CLAUDE_CODE_VERSION"; \
    fi \
    && npm cache clean --force

FROM worker-node
ARG CODEX_VERSION=""
ARG CLAUDE_CODE_VERSION=""
# Managed Claude Code hook profile, computed by `agentsandbox build` from
# CLAUDE_CODE_VERSION: v1 before 2.1.295, v1-onfailure from 2.1.295. A direct
# engine build must pass the profile matching its exact Claude Code pin.
ARG CLAUDE_ACTIVITY_PROFILE=""
LABEL ai-guard.image.recipe="images/worker.Dockerfile" \
    ai-guard.provider.codex.requested-version="${CODEX_VERSION}" \
    ai-guard.provider.claude-code.requested-version="${CLAUDE_CODE_VERSION}"
ARG CVE_BASE_REFRESH=0
ARG DEBIAN_SEC_EPOCH=20261221-CVE-2026-150246
RUN DEBIAN_FRONTEND=noninteractive apt-get --error-on=any update \
    && DEBIAN_FRONTEND=noninteractive apt-get upgrade --yes \
    && DEBIAN_FRONTEND=noninteractive apt-get install --yes --no-install-recommends bash git python3 python3-pip python3-venv curl ca-certificates build-essential pkg-config tar coreutils findutils \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/* \
    && usermod --login agent --home /home/agent node \
    && groupmod --new-name agent node \
    && mkdir -p /workspace /home/agent \
    && chown 1000:1000 /workspace /home/agent
# Fail the build if a mirror or a cached base predates the Trixie fixes.
RUN set -eu; \
    check_minimum() { \
      installed="$(dpkg-query -W -f='${Version}' "$1")"; \
      dpkg --compare-versions "$installed" ge "$2" || { echo "$1: $installed < $2" >&2; exit 1; }; \
    }; \
    for pkg in libc6 libc-bin; do check_minimum "$pkg" '2.41-12+deb13u6'; done; \
    check_minimum libzstd1 '1.5.7+dfsg-1+deb13u1'; \
    for pkg in passwd login.defs; do check_minimum "$pkg" '1:4.17.5-0+deb13u1'; done
COPY --from=rust-toolchain /usr/local/cargo/ /usr/local/cargo/
COPY --from=rust-toolchain /usr/local/rustup/ /usr/local/rustup/
# Optional providers are staged in `provider-npm` and linked only to their own
# binary paths before the immutable product binaries and hook configs are copied.
COPY --from=provider-npm /opt/ai-guard-providers /opt/ai-guard-providers
RUN if [ -n "$CODEX_VERSION" ]; then \
      test -x /opt/ai-guard-providers/bin/codex \
      && ln -s /opt/ai-guard-providers/bin/codex /usr/local/bin/codex; \
    fi \
    && if [ -n "$CLAUDE_CODE_VERSION" ]; then \
      case "$(dpkg --print-architecture)" in \
        amd64) CLAUDE_ARCH=x64 ;; \
        arm64) CLAUDE_ARCH=arm64 ;; \
        *) echo "unsupported Claude Code architecture" >&2; exit 1 ;; \
      esac \
      && CLAUDE_NATIVE="/opt/ai-guard-providers/lib/node_modules/@anthropic-ai/claude-code/node_modules/@anthropic-ai/claude-code-linux-${CLAUDE_ARCH}/claude" \
      && if [ -x "$CLAUDE_NATIVE" ]; then \
        ln -s "$CLAUDE_NATIVE" /usr/local/bin/claude; \
      else \
        test -x /opt/ai-guard-providers/bin/claude \
        && ln -s /opt/ai-guard-providers/bin/claude /usr/local/bin/claude; \
      fi; \
    fi
# Builder and final image both use Debian trixie (glibc 2.41). The bootstrap
# is a native Rust binary; its source and credential configuration stay outside
# the worker image, and credentials arrive only through the private handoff.
COPY --from=provider-build --chown=0:0 --chmod=0555 /build/target/release/ai-guard-provider /usr/local/bin/ai-guard-provider
# The relay helper is immutable product code on the readonly image root. It
# receives no workload proof, provider credential or control-network access.
COPY --from=provider-build --chown=0:0 --chmod=0555 /build/target/release/ai-guard-relay /usr/local/bin/ai-guard-relay
# The activity client/helper is immutable product code on the readonly root.
# Hooks use fixed arguments. Only the helper reads the broker's capability offer.
COPY --from=provider-build --chown=0:0 --chmod=0555 /build/target/release/ai-guard-activity /usr/local/bin/ai-guard-activity
COPY --chown=0:0 --chmod=0444 images/provider-activity/claude-code/managed-settings.v1.json images/provider-activity/claude-code/managed-settings.v1-onfailure.json /usr/share/ai-guard/provider-activity/claude-code/
COPY --chown=0:0 --chmod=0444 images/provider-activity/codex/requirements.toml /usr/share/ai-guard/provider-activity/codex/
COPY --chown=0:0 --chmod=0444 LICENSE NOTICE /usr/share/licenses/ai-guard/
RUN chmod 0755 /usr/share/licenses/ai-guard
# Each installed client gets its managed hook configuration, root-owned and
# read-only; the provider bootstrap refuses to start a client without it.
RUN if [ -n "$CLAUDE_CODE_VERSION" ]; then \
      install -d -o 0 -g 0 -m 0755 /etc/claude-code \
      && install -o 0 -g 0 -m 0444 "/usr/share/ai-guard/provider-activity/claude-code/managed-settings.$CLAUDE_ACTIVITY_PROFILE.json" /etc/claude-code/managed-settings.json; \
    fi \
    && if [ -n "$CODEX_VERSION" ]; then \
      install -d -o 0 -g 0 -m 0755 /etc/codex \
      && install -o 0 -g 0 -m 0444 /usr/share/ai-guard/provider-activity/codex/requirements.toml /etc/codex/requirements.toml; \
    fi
ENV HOME=/home/agent \
    RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/home/agent/.cargo \
    PATH=/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    LANG=C.UTF-8
WORKDIR /workspace
USER 1000:1000
CMD ["/usr/bin/id"]
