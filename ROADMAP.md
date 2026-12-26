# Roadmap

Direction, not promises. Each release has a gate it must pass.

| Version | Theme | Highlights | Gate |
|---|---|---|---|
| **v0.1.0** (released) | Public preview | read-only live tools, sandbox over read-only mirror, SSM + direct transports, OIDC + bot tokens, hash-chained audit, admin console | unit + e2e green, release pipeline with SBOM and provenance |
| **v0.2.0-rc.1** (released) | Release candidate | everything marked ✓ below | CI green on every target |
| v0.2.0 | Field-proven | ✓ e2e on Ubuntu 22.04/24.04/26.04, Debian 12, Amazon Linux 2023 in CI · ✓ AppArmor profiles tested on real hosts · ✓ fuzzing · real-cloud pilot findings | two weeks on real staging hosts |
| v0.3.0 | Containers and signals | ✓ `docker_ps` / `docker_logs` via read-only Docker proxy · ✓ opt-in alerts (Slack and Teams) | ✓ proxy attack tests |
| v0.4.0 | Beyond AWS | ✓ SSH jump-host transport · ✓ generic OIDC (Okta, Google, Keycloak, Auth0) · Helm chart · Tailscale SSH, GCP IAP, Azure Bastion | live sign-in with each provider |
| v0.5.0 | Enterprise | ✓ KMS-backed CA · ✓ policy hot reload · console SSO · OpenTelemetry | |
| v0.6.0 | Incident response | ✓ root helper with `net_connections`, `proc_detail`, `persistence` · ✓ incident mode with `incident_snapshot` (Linux and Windows) to a write-only evidence sink · ✓ `memory_capture` with a two-person rule · ✓ evidence mirror paths · `kube_read` for EKS ([design](docs/design/kube-read.md)) · console approvals per person (SSO) | one incident drill on real staging hosts per OS, evidence verified from the bucket |
| v0.7.0 | Two routes | ✓ check-in agent (outbound only, signed tasks, local floor, presigned evidence, heartbeat baseline, journal, self-update) · ✓ routing per host, tag or group · Windows agent routed for its catalog · GCP identity and TPM binding · macOS agent ([design note](docs/agent.md#macos-design-note-not-built)) | agent route on real staging hosts per OS, Windows service tested by hand |
| v1.0.0 | Stable | frozen config and certificate format, third-party security audit | audit published |

Have a use case that is not here? Open a
[discussion](https://github.com/nguyencongnamit/ssh-mcp/discussions).

**Never on the roadmap:** write access, arbitrary command execution on
targets, or an LLM as the blocking gate.
