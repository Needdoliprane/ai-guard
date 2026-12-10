# Source and immutable multi-platform digest verified against Quay
# (`docker buildx imagetools inspect`) on 2026-12-10 (aligned with ovtp-ops
# Keycloak 26.8.2); see README.md.
FROM quay.io/keycloak/keycloak:26.8.2@sha256:b12c63c23040beff917078db3d32acfefae21383dc96362cd4b47dd7a9e3ec43

# Prepare Quarkus at build time so the runtime filesystem can remain read-only.
# dev-file and a single local cache are deliberate DEMO-only choices.
RUN /opt/keycloak/bin/kc.sh build --db=dev-file --health-enabled=false --metrics-enabled=false
COPY --chown=1000:0 ai-guard-demo-realm.json /opt/keycloak/data/import/ai-guard-demo-realm.json
ENTRYPOINT ["/opt/keycloak/bin/kc.sh"]
