# Build with the tests/support directory as its own context.
# WORKER_IMAGE is the locally built product worker with its pinned Rust toolchain.
ARG WORKER_IMAGE=ai-guard-worker:local
FROM ${WORKER_IMAGE} AS compiler
USER 0:0
COPY conversation_peer.rs /tmp/conversation_peer.rs
RUN --network=none rustc --edition=2024 -D warnings -C opt-level=s /tmp/conversation_peer.rs -o /tmp/ai-guard-conversation-peer

FROM ${WORKER_IMAGE}
COPY --from=compiler --chown=0:0 --chmod=0555 /tmp/ai-guard-conversation-peer /usr/local/bin/ai-guard-conversation-peer
