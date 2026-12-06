# Initialize and maintain V1 human sources

[Français](README.fr.md) · [Setup index](../README.md) · [Named local access](../identity/README.md) · [SSO](../sso/README.md)

## Install on a fresh V1 Store

Use `agentsandbox human-sources initialize-native` for a new private
SQLite installation, then start the normal gateway with its published
registry, manifest (`closure/manifest.json`) and control config revision. The bootstrap creates Store15
and can enroll a named operator as the tenant administrator
([default and exact set](../identity/README.md#initialize-a-named-operator-on-a-fresh-v1-sqlite-store)).
For a new Compose project and an empty volume, use
`agentsandbox up --initialize-new` with the operator name and organization.
[Native SQLite commands](../identity/README.md#native-sqlite-v1) · [Compose setup](../local/README.md#create-the-stack-configuration)

The dated test on `7e14109b` covers a real native SQLite gateway and CLI
on macOS ARM64 over loopback, including authentication after restart.
Compose on Docker and on Podman, and Keycloak and SSO with native V1,
remain to be qualified separately. [SQLite test record](../../engineering/VALIDATION.md#28-novembre-2026--démarrage-sqlite-natif-et-connexion-locale-après-redémarrage)

<a id="v1-backup-restore"></a>

## Back up V1

Before offline maintenance, stop the gateway, workers' control consumers
and automatic restarts. Back up each native tenant Store with
`agentsandbox audit-backup create`, which writes a verified copy and its
manifest into a new private directory, and check it with
`audit-backup verify`. Also retain, privately and with their provenance,
the registry, manifest, envelope and credential files. For Compose, also
retain the matching host configuration and source receipt.

Returning a backup to service is outside V1, by the
[maintainer decision of 29 November 2026](../../engineering/DECISIONS.md#29-novembre-2026--retrait-du-legacy-kubernetes-natif-et-copyright): V1 delivers the verified
backup only, and local development and test bases are disposable and may be
recreated. The V1 manifest binds each Store to the physical identity of its
file, so a copy placed at the original path is another file and the owned
startup refuses it: copying a backup back in place is not a restore. Keep
the original installation intact.
[Verified backup](../audit-retention/README.md#verified-backup-of-a-native-store) · [Decision](../../engineering/DECISIONS.md#29-novembre-2026--retrait-du-legacy-kubernetes-natif-et-copyright)

## Historical adoption and migrations

The pre-V1 adoption and in-place upgrade subcommands (`human-sources prepare`, `human-sources check`, `human-sources apply`, `human-sources resume-prepare`, `human-sources resume`, `human-sources upgrade-egress`, `human-sources human-rights install|resume`, and the gateway flag `--human-sources-activation`) were **retired and removed from the V1 CLI**. Native V1 starts on fresh Store15 storage via `agentsandbox human-sources initialize-native` or `agentsandbox up --initialize-new`, which include the egress catalog and `human_rights_v2` / `session_prepare_v1` markers from creation.

### Adopt existing human sources

**Retired in V1.** Earlier pre-V1 binaries adopted an existing local Store13/Auth4 tenant union in place through `human-sources prepare` / `check` / `apply` / `resume-prepare` / `resume`, publishing an activation artifact loaded by the removed `--human-sources-activation` gateway flag. The [dated software validation](../../engineering/evidence/2026-11-13/human-sources-operator/README.md) preserves that historical record. On V1 binaries, do not invoke those removed commands; keep any legacy databases archived read-only and initialize a fresh native Store15 installation instead.

### Prepare a tenant for the egress policy registry

**Retired in V1.** The pre-V1 `human-sources upgrade-egress` subcommand upgraded an adopted Store14 source to Store15 with a deny-all egress genesis. It is removed from the V1 CLI because `initialize-native` and `up --initialize-new` create Store15 directly with the egress registry initialized in deny-all state from creation.

### In-place identity markers on adopted stores

**Retired in V1.** The pre-V1 `human-sources human-rights install` and `human-sources human-rights resume` subcommands appended `human_rights_v2` and the full `session_prepare_v1` catalog onto adopted Store14/15 databases. They are removed from the V1 CLI because fresh V1 Store15 installations create those markers and tables automatically at initialization.

### Validation scope

The [dated operator and owned-startup evidence](../../engineering/evidence/2026-11-13/human-sources-operator/README.md)
records **107 unique named functions passing on the same frozen source**, in
**two separate campaigns: 34 then 73**, with no failed or ignored function or
accepted omission. This is not one run of 107 tests. The first campaign's
all-targets check passes; the second explicitly reuses that exact-source result
without repeating the check. Each campaign compiles the selected test artifacts
and checks the normal CLI help. The evidence records actual registration,
results, independent review, source preservation and resource closure.

The [initial W0 implementation record](../../engineering/evidence/2026-11-13/human-owned-startup/README.md)
retains its historical source and implementation-time `NOT_RUN` statement; its
appendix links the later validation. The
[earlier source-validation evidence](../../engineering/evidence/2026-11-13/human-source-validation/README.md)
also keeps its own sources and limited results. These histories are not
rewritten or transferred to another checkout.

The validation covers isolated Linux ARM64 software with real private SQLite
fixtures and local HTTP/CLI behavior. It does not qualify physical power loss,
native macOS, business workers or their Docker/Podman/Kubernetes adapters, a real
IdP or provider, frontend/browser behavior, a full test suite, strict Clippy, a
release or 100 workers. The owned profile deliberately adopts only identity and
resources GETs; selected OIDC stays retained with its known handlers closed.
Human approval/launch, egress control and modern identity provisioning remain
outside this profile. No production gate or audit finding is closed.
