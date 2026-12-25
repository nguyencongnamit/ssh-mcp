# Design: `kube_read` (read-only Kubernetes evidence)

Status: **design only, not implemented.** Nothing in this document ships
code or changes a cluster.

## Goal

During an incident on an EKS workload, an agent needs what `ps`,
`journal` and `net_connections` give it on a VM: what is running, what
changed, what it logged, and which images it came from. It must get that
without any way to change the cluster, run code in a pod, or read secrets.

## Non-goals

- No `exec`, `attach`, `port-forward`, `cp`, debug or ephemeral containers.
- No reads of `secrets`, service account tokens or `configmaps` (they
  often hold credentials; see [Open questions](#open-questions)).
- No generic API passthrough (`kubectl get <anything>`) and no free-form
  label selectors or field paths beyond the fixed arguments below.
- No kubelet API (`nodes/proxy`), which would reach exec through the
  back door.
- No other managed Kubernetes in the first version. The access model below
  is EKS-specific; the tools are not.

## Tools

One MCP tool, `kube_read`, with a `view` argument, so policy can grant it
as a whole. Each view is a fixed set of GET requests to fixed API paths.

| view | API reads | returns |
|---|---|---|
| `pods` | `GET /api/v1/namespaces/{ns}/pods` (or all namespaces) | name, namespace, node, phase, restarts, start time, owner kind/name, service account name, host network/PID flags, privileged/added capabilities, host path volumes, container names and images |
| `pod` | `GET .../pods/{name}` | the above for one pod plus container status (last state, exit code, reason), probes, resource limits, **env variable names only** (values and `valueFrom` dropped on the server before output), mounted volume names and types |
| `events` | `GET /api/v1/namespaces/{ns}/events` (or all), `since` | type, reason, object, count, first/last seen, message |
| `logs` | `GET .../pods/{name}/log?container=&sinceSeconds=&tailLines=&previous=` | log lines, capped |
| `images` | `GET /api/v1/pods` (all namespaces) | distinct image references with the digest from `status.containerStatuses[].imageID`, the pods using each, and pods whose image has no digest (mutable tag) |
| `workloads` | `GET` deployments, daemonsets, statefulsets, jobs, cronjobs, replicasets | name, namespace, replicas, images, generation, last change time; cronjob schedules and suspend flags |

Arguments, validated in `internal/protocol` like every other tool:

| arg | rule |
|---|---|
| `cluster` | an inventory cluster ID, like `host` |
| `view` | one of the views above |
| `namespace` | DNS-1123 label, or empty for all (only `pods`, `events`, `images`, `workloads`) |
| `name` | DNS-1123 subdomain, required for `pod` and `logs` |
| `container` | DNS-1123 label, optional |
| `since` | duration, max 24h (`events`, `logs`) |
| `tail` | 1–5000 lines (`logs`), default 500 |
| `previous` | boolean (`logs`) |

The server builds each request URL from these values with
`url.PathEscape` and fixed query keys. There is no field for a raw path,
verb, selector or body.

## Access model (EKS)

```mermaid
flowchart LR
  S[ssh-mcp server<br/>IAM role] -->|STS presigned<br/>GetCallerIdentity token| E[EKS API server]
  E -->|access entry| G[Kubernetes group<br/>ssh-mcp-read]
  G -->|ClusterRoleBinding| R[ClusterRole<br/>ssh-mcp-read]
```

- **Identity.** The server's existing IAM role. The bearer token is the
  standard EKS token (a presigned STS `GetCallerIdentity` URL), made in
  process with the AWS SDK, valid 15 minutes, never written to disk.
- **EKS access entry** for that role, type `STANDARD`, with Kubernetes
  group `ssh-mcp-read` and **no** access policy associated (in
  particular not `AmazonEKSClusterAdminPolicy` or `AmazonEKSAdminPolicy`).
  `AmazonEKSViewPolicy` is close, but it is AWS-managed and may widen
  later; a ClusterRole the operator owns is pinned.
- **ClusterRole `ssh-mcp-read`**, verbs `get`, `list` only (no `watch`):

  | apiGroups | resources |
  |---|---|
  | `""` | `pods`, `pods/log`, `events`, `namespaces`, `nodes` |
  | `events.k8s.io` | `events` |
  | `apps` | `deployments`, `daemonsets`, `statefulsets`, `replicasets` |
  | `batch` | `jobs`, `cronjobs` |

  Absent on purpose: `secrets`, `configmaps`, `serviceaccounts` (and
  `serviceaccounts/token`), `pods/exec`, `pods/attach`,
  `pods/portforward`, `pods/ephemeralcontainers`, `nodes/proxy`,
  `services/proxy`, every `create`/`update`/`patch`/`delete`/`impersonate`/
  `bind`/`escalate` verb, and every wildcard.
- **Namespace scoping**, when wanted, is a RoleBinding per namespace
  instead of the ClusterRoleBinding. The server's policy narrows further
  but is not the boundary; RBAC is.
- **Network.** The server reaches the cluster's API endpoint (private
  endpoint from the server's VPC, or the public endpoint with a CIDR
  allow list). No in-cluster agent.

The deploy kit would ship the ClusterRole, the binding and a script that
prints (does not run) the `aws eks create-access-entry` command, plus a
self-check that runs `kubectl auth can-i --list` as the group and fails if
anything outside the table appears.

## Output pipeline

Same as every tool: size cap, redaction, untrusted fence, audit of size and
redaction count only. Additionally, before redaction, the server drops
whole fields it never forwards: `env[].value`, `env[].valueFrom`,
`envFrom`, annotations whose key contains `last-applied-configuration`,
and `managedFields`. Pod specs are re-rendered from typed structs, so an
unknown field cannot pass through by accident.

Log lines are untrusted text (an attacker controls them) and stay inside
the fence.

## Policy and audit

- Inventory gets a `clusters:` list (ID, EKS cluster name, region,
  profile, tags), and policy rules match clusters by tag, like hosts.
- `kube_read` is a normal read tool, not an incident-mode tool. A
  deployment that wants it only during incidents can put it in an
  `incident_mode`-gated rule; that needs no new mechanism.
- Every call is audited with cluster, view, namespace, name; alerts as
  for other tools.

## Threats

| Threat | Control | Residual |
|---|---|---|
| Agent runs code in a pod | no exec/attach/ephemeral/proxy in RBAC; no tool field for it | none known |
| Secret read | no `secrets`/`configmaps`/SA token in RBAC; env values dropped on the server | secrets printed to logs or set as plain annotations can reach the model (redaction filters known formats) |
| RBAC drift (someone widens the role) | self-check `auth can-i --list` in the deploy kit; ClusterRole owned by the operator, not AWS-managed | needs re-running after cluster changes |
| Prompt injection via logs or events | untrusted fence, no write tools | can steer reads |
| Server compromise | attacker gets the same get/list on the cluster | medium: cluster-wide read of pod specs and logs |
| Large clusters / huge logs | output cap, `tail` ≤ 5000, `since` ≤ 24h, `limit`/`continue` paging with a page cap | partial results are marked |
| Token theft | 15-minute token, in memory only | low |

## Testing plan

- Unit and fuzz tests for the argument schema and URL building (path
  traversal in `namespace`/`name`, encoded slashes, query injection).
- Golden tests that pod rendering drops env values and managed fields.
- e2e against a kind cluster in the testbed with the same ClusterRole,
  bound to a token for the server: a planted pod with a secret env value
  and a log line carrying an injection string. Checks: value never in
  output; `pods/exec`, `secrets` and `nodes/proxy` return 403 at the API
  (proving RBAC, not just the server, refuses); log line inside the fence.
- `auth can-i --list` self-check in CI against kind.

## Open questions

1. `configmaps`: often useful (app config), often hold credentials. Off
   in v1; maybe a per-cluster opt-in with key names only.
2. `watch` for live event streams: not in v1 (calls are request/response).
3. Non-EKS clusters: same tools with a kubeconfig-based identity; the
   access model section would need a per-provider variant.
