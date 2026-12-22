# Security Policy

[Français](SECURITY.fr.md)

## Reporting a vulnerability

Report vulnerabilities privately through **GitHub Security Advisories** of this repository: open the repository's **Security** tab and choose **Report a vulnerability**. Do not put vulnerabilities or reproduction details in issues, pull requests or discussions.

**Current state of the channel.** GitHub private vulnerability reporting is enabled for this public repository. Maintainers handle reports in draft security advisories. No email address, bounty or response-time commitment is offered.

## What to include

*   A clear and concise description of the issue and the affected component (gateway, broker, dashboard, worker image, release archives, documentation).
*   The version (`agentsandbox version --json`) or commit, and the runtime (Docker, Podman) when relevant.
*   Steps to reproduce, using synthetic data only. Never include real credentials, tokens or customer data.
*   An assessment of the potential impact.

## Handling procedure

1.  **Receive.** A maintainer opens or accepts the draft advisory. The report stays private to the advisory participants.
2.  **Acknowledge.** A maintainer answers in the advisory. No fixed delay is promised.
3.  **Triage.** The maintainer reproduces the report against the current checkout and compares it with the known findings in [the audit follow-up](docs/engineering/AUDIT_FOLLOWUP.md). The advisory records the outcome: confirmed, needs information, duplicate or rejected, with the reason.
4.  **Fix.** A confirmed issue is fixed in a private advisory branch with a regression test, then independently reviewed.
5.  **Release and disclosure.** The fix ships in a release. The advisory is then published with the affected and fixed versions, and the reporter is credited unless they decline.

## Supported versions

Only the latest published release is considered for fixes. ai-guard has not been qualified for production; see [the production-readiness gates](docs/engineering/PRODUCTION_READINESS.md).

## Verifying release artifacts

Release archives are published with `SHA256SUMS`, `SHA256SUMS.txt`, a CycloneDX SBOM, a `BUILD-INFO` file in each archive that records its tag, commit and workflow run, SLSA v1 build provenance attestations (`actions/attest-build-provenance`), and Cosign (`v3.1.7`) OCI image signatures on the promoted `ai-guard-control` digests (`ghcr.io` and `docker.io/dolicorp`). The verification procedure is in [the installation guide](docs/setup/release/install.md).
