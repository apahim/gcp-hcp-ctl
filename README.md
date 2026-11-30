# gcp-hcp-ctl

CLI for managing GCP Hosted Control Plane (HCP) clusters.

Part of the [GCP HCP](https://github.com/openshift-online/gcp-hcp) project. See [design decisions](https://github.com/openshift-online/gcp-hcp/tree/main/design-decisions) for architectural context.

## Quick Start

```bash
# Build
make build

# Configure (project and region are required)
mkdir -p ~/.gcphcpctl
cat > ~/.gcphcpctl/config.yaml << EOF
project: your-gcp-project-id
region: us-central1
EOF

# Or use flags / env vars instead
export GCPHCPCTL_PROJECT=your-gcp-project-id
export GCPHCPCTL_REGION=us-central1
```

## Commands

### Cluster Lifecycle (`cluster`)

Create, inspect, list, delete, and log in to clusters via the platform API server.

```bash
# Create a cluster from pre-provisioned IAM and network configs
gcphcpctl cluster create my-cluster \
  --iam-config-file iam-config.json \
  --network-config-file network-config.json \
  --version 4.22.0-rc.5 --channel-group candidate

# Create a cluster with automatic infrastructure provisioning
gcphcpctl cluster create my-cluster \
  --setup-infra --project my-project \
  --version 4.22.0-rc.5 --channel-group candidate

# Enable the cluster Ingress capability (*.apps DNS, default wildcard certificate)
# iam-config.json must come from 'gcphcpctl iam create --enable-ingress'
gcphcpctl cluster create my-cluster \
  --iam-config-file iam-config.json \
  --network-config-file network-config.json \
  --version 4.22.0-rc.5 --channel-group candidate --enable-ingress

# Same in one step: create the ingress account during --setup-infra
gcphcpctl cluster create my-cluster \
  --setup-infra --project my-project --enable-ingress \
  --version 4.22.0-rc.5 --channel-group candidate

# Dry run (show payload without creating)
gcphcpctl cluster create my-cluster \
  --iam-config-file iam-config.json \
  --network-config-file network-config.json \
  --dry-run

# Get a cluster by name or ID
gcphcpctl cluster get my-cluster
gcphcpctl cluster get my-cluster -o json

# List all clusters
gcphcpctl cluster list
gcphcpctl cluster list -o json

# Delete a cluster (requires confirmation)
gcphcpctl cluster delete my-cluster --confirm

# Log in to a cluster (configures kubeconfig with gcloud exec auth)
gcphcpctl cluster login my-cluster

# Log in with a custom kubeconfig path
gcphcpctl cluster login my-cluster --kubeconfig ~/.kube/config
```

Cluster commands use the platform API endpoint discovered from `--region` and
`--env` (or their environment variables or config keys). To override the API
endpoint, set `--api-endpoint`, `GCPHCPCTL_API_ENDPOINT`, or the `api_endpoint`
config key.

#### Manual control-plane upgrades

Request a minor stream or an exact release through the existing Cluster.
Version strings must not contain whitespace, a leading `v`, or build metadata:

```bash
# Let the server select the newest eligible patch in the requested minor
gcphcpctl cluster upgrade control-plane my-cluster --version 4.23

# Request an exact eligible release
gcphcpctl cluster upgrade control-plane my-cluster --version 4.23.9

# Inspect the running version, target, and upgrade conditions
gcphcpctl cluster get my-cluster
```

The command patches only `spec.release.version`, preserving channel and
maintenance settings. The server validates the upgrade path and approves the
rollout when its checks permit it. Saving the desired release does not mean
rollout has started. `cluster get` shows the observed **Current Version** and
desired **Target Version** separately, including while an upgrade is pending or
being applied. The upgrade command also supports `-o json` and `-o yaml` to return
the updated Cluster.
Text lists add a **TARGET VERSION** column when any listed cluster has a pending
target; the **VERSION** column continues to show the observed release.

### Nodepool Management (`nodepool`)

Create, inspect, list, scale, upgrade, and delete nodepools via the platform API server.

```bash
# Create a nodepool in a cluster
gcphcpctl nodepool create my-nodepool --cluster my-cluster \
  --zone us-central1-a --subnet my-subnet --version 4.22.0 --replicas 2
gcphcpctl nodepool create workers --cluster my-cluster \
  --zone us-central1-a --subnet my-subnet --version 4.22.0 \
  --replicas 3 --instance-type n2-standard-8 --disk-size 200
gcphcpctl nodepool create workers --cluster my-cluster \
  --zone us-central1-a --subnet my-subnet \
  --replicas 2 --version 4.22.0-rc.5 --channel-group candidate

# Get a nodepool by name or ID
gcphcpctl nodepool get my-nodepool
gcphcpctl nodepool get my-nodepool -o json

# List all nodepools (or filter by cluster)
gcphcpctl nodepool list
gcphcpctl nodepool list --cluster my-cluster
gcphcpctl nodepool list -o json

# Scale a nodepool
gcphcpctl nodepool scale my-nodepool --replicas 5

# Request an upgrade (preserves an existing schedule; immediate if none exists)
gcphcpctl nodepool upgrade my-nodepool --version 4.22.16

# Schedule the earliest upgrade start (RFC 3339)
gcphcpctl nodepool upgrade my-nodepool --version 4.22.16 \
  --start-time 2026-11-20T03:00:00Z

# Explicitly clear a pending schedule to make the upgrade immediately eligible
gcphcpctl nodepool upgrade my-nodepool --version 4.22.16 --clear-start-time

# Inspect upgrade progress and conditions on the NodePool
gcphcpctl nodepool get my-nodepool

# Delete a nodepool (requires confirmation)
gcphcpctl nodepool delete my-nodepool --confirm
```

Upgrades update `spec.release.version` and optional `spec.release.upgradeStartTime`
on the existing NodePool. Targets require a full version, including the patch and
any prerelease suffix (for example, `5.1.0-ec.2`). The server validates eligibility
and rejects release changes while an upgrade is in progress. Repeating identical
settings is idempotent. `--start-time` is the earliest permitted start, not a
promise of an exact start time. Omitting `--start-time` preserves the existing
schedule. `--clear-start-time` explicitly sends `upgradeStartTime: null` to remove
it; this flag cannot be combined with `--start-time`.
Start times must use whole seconds; fractional timestamps are rejected.

`nodepool get` shows the observed `status.version` as **Current Version** and the
desired release as **Target Version**. Lists show the observed **VERSION** and a
separate **TARGET VERSION** while an upgrade is pending or progressing. Upgrade
conditions appear in `nodepool get`; `-o json` and `-o yaml` return the NodePool resource.

Nodepool commands use the same endpoint discovery as cluster commands, and the
same `GCPHCPCTL_API_ENDPOINT` / `api_endpoint` escape hatch to bypass it.

### Platform API errors and troubleshooting

Cluster and nodepool commands add operation or resource context to a fixed, safe
error label. For example, command stderr can contain:

```text
Error: listing clusters: not authenticated
Error: listing clusters: permission denied
Error: looking up cluster "missing" in project "my-project": not found
Error: creating nodepool: service unavailable; check the resource before retrying
```

`not authenticated` means the request did not have accepted authentication.
`permission denied` is a generic access-denied label, **not** a diagnosis of a
missing role, binding, or policy rule. Check the selected project and configured
identity source; if access is expected, contact an administrator. ESPv2 may
reject a request before it reaches the Platform API, and not every 401 response
has a representation the CLI can interpret.

Other validation, conflict, not-found, and service errors also use fixed labels.
Normal errors omit HTTP codes, the words `Platform API`, and free-form server
`message`, `details`, and `causes`, including any tokens, authorization headers,
claims, or credential-bearing URLs in those fields. The typed
`platformapi.HTTPError` retains HTTP status and request metadata for callers
and tests. Unsupported response content types, token acquisition failures, and
network failures may instead display `request failed`; a timeout can display
`request timed out`. When the `gcloud` fallback cannot obtain an identity token,
the CLI instead reports `not authenticated; run gcloud auth login`. `-o json`
changes successful result output, not this error contract. Failed commands exit
non-zero.

If a create fails and its outcome is uncertain, inspect the resource before
retrying. For `cluster create --setup-infra`, inspect the cluster **and** the
provisioned IAM/network resources before retrying or cleaning up; repeating
setup blindly may provision another set of resources.

### API tracing and verbosity

Use kubectl-style numeric verbosity (`--v=N` or `-v=N`) for progressively more
HTTP detail on stderr while normal command output stays on stdout:

```bash
gcphcpctl cluster list --v=6
# Include the serialized JSON POST payload and successful response body:
gcphcpctl rolebinding create test-rb --subject=user@example.com --platform-role=cluster-admin -v=8
gcphcpctl nodepool list -v=6 -o json >nodepools.json 2>api-trace.log
GCPHCPCTL_VERBOSITY=6 gcphcpctl cluster list
gcphcpctl cluster list --v=0
```

The default is 0. You can also set `verbosity: 6` in the config file. Flags
override `GCPHCPCTL_VERBOSITY`, which overrides the config file; explicit `0` at a
higher priority disables tracing. Levels must be nonnegative integers. `-v6` and
`-v 6` also work; bare `-v` requires a value. The standalone `gcphcpctl-ops` binary
supports the same flag and setting.

- Levels 0–5: no additional HTTP tracing.
- Level 6: method, sanitized URL, response status, and elapsed time.
- Level 7: also request headers, with credential-bearing and unknown header values
  redacted.
- Level 8: also response headers and supported request/response JSON bodies,
  truncated to 1,024 bytes after redaction.
- Level 9: also a redacted curl representation and DNS/connect/TLS/first-byte
  timing details; the body output limit increases to 10,240 bytes.
- Level 10 and above: the same details with no JSON body output truncation.

These HTTP detail thresholds and output limits follow client-go. Tracing remains
invocation-scoped rather than enabling global klog output; credentials are never
intentionally unmasked at higher levels. The curl representation excludes the
body, which is logged separately, and is not a credential-complete replay command.

Each HTTP attempt gets a timestamped start line containing a request ID, method,
and sanitized URL, followed by a matching completion line with numeric status
and elapsed time. Application-level retries and redirects produce separate pairs;
internal connection retries within Go's HTTP transport are not separately traced.
Timing ends when response headers arrive, not when a streaming body finishes.
At level 9+, `connect` sums completed connection attempts (including failed and
overlapping attempts), so it can exceed elapsed wall time. `first_byte` measures
from base-transport timing start to the first response byte, including a possible
100 Continue response; it is not measured from upload completion. A timing with
no observed callback is shown as zero.
Failed transport attempts use fixed error labels, not raw error prose; a failure
before token acquisition completes produces no API request trace.

Body logging is limited to complete JSON (`application/json` and supported
`+json` content types). Credential-like fields, Kubernetes Secret data, and
recognized embedded credential strings/URLs are redacted before truncation.
Request logging uses a replayable body snapshot and never consumes the body sent
to the server. Response logging observes only bytes the caller reads, emitting a
body entry at EOF or after a complete known-length read followed by Close; it
never pre-reads or drains a response.

Explicit omission markers explain non-replayable requests, incomplete/malformed
JSON, encoded or unsupported bodies, SSE/NDJSON/watch streams, and non-success
response bodies. Error response bodies remain omitted to preserve the CLI's safe
error-normalization contract. At levels 8 and 9, JSON capture is limited to 16 MiB;
larger bodies are omitted rather than redacting an incomplete prefix. Level 10
removes this capture limit too and can consume substantial memory for large JSON
responses. Recognized streams are not captured, and no response is forced to completion.

Authorization, cookies, API keys, and unknown header values are masked. URL
hostnames/IP addresses and ports are replaced with `REDACTED` in request traces,
curl diagnostics, and URLs embedded in headers or JSON bodies. Request destinations
are unchanged. URL userinfo/fragments are omitted, workflow callback identifiers
are redacted, and query values are redacted by default except narrowly validated
metadata values.
Redaction cannot identify every sensitive value in arbitrary application data:
resource names, subjects/emails, and ordinary body fields remain visible. Treat
high-verbosity logs as sensitive operational data and review them before sharing.
Verbosity does not change normal command output, error labels, or exit status.

Coverage is intentionally limited to the Platform API, endpoint discovery,
Cloud Run diagnose/chat HTTP calls, direct Workflows REST calls (callbacks and
PAM-tag checks), and the companion's PagerDuty HTTP calls. It does **not** trace
Google SDK REST/gRPC clients (including Workflows execution/management, PAM,
IAM, networking, and audit logging), credential/token exchanges, calls inside
`gcloud` subprocesses, or API calls made remotely by Cloud Workflows or agents.
An untraced command may therefore make API calls without producing trace lines.

### IAM Infrastructure for Hosted Clusters (`iam`)

Create and destroy Workload Identity Federation (WIF) infrastructure for
HyperShift clusters, including WIF pools, OIDC providers, and Google Service
Accounts with IAM role bindings.

```bash
# Create IAM infrastructure for a cluster
gcphcpctl iam create <infra-id> --oidc-issuer-url https://oidc.example.com/my-cluster
gcphcpctl iam create <infra-id> --oidc-jwks-file /path/to/jwks.json
gcphcpctl iam create <infra-id> --oidc-issuer-url https://oidc.example.com --output-file iam-output.json

# Also create the optional ingress-operator service account
gcphcpctl iam create <infra-id> --oidc-issuer-url https://oidc.example.com --enable-ingress

# Destroy IAM infrastructure for a cluster
gcphcpctl iam destroy <infra-id>
gcphcpctl iam destroy <infra-id> --yes    # skip confirmation prompt
```

All create operations are idempotent (safe to run multiple times). Destroy
operations tolerate not-found errors gracefully.

The `ctrlplane-op` service account is granted `roles/compute.securityAdmin` so
the control-plane-operator can manage the worker firewall rule. Re-run
`gcphcpctl iam create <infra-id>` on clusters created before this grant existed
to apply it.

#### Optional Ingress service account

The cluster Ingress capability is opt-in. `--enable-ingress` additionally
creates the `ingress-op` service account (project role `roles/dns.admin`, WIF
binding to `openshift-ingress-operator/ingress-operator`) and reports its email
in the create output as `serviceAccounts.ingress-op`:

```json
{
  "serviceAccounts": {
    "ctrlplane-op": "<infra-id>-ctrlplane-op@<project>.iam.gserviceaccount.com",
    "ingress-op": "<infra-id>-ingress-op@<project>.iam.gserviceaccount.com"
  }
}
```

Without the flag no ingress account is created and the output keeps its previous
shape, so existing automation is unaffected. `cluster create` sets
`spec.platform.gcp.workloadIdentity.serviceAccountsRef.ingressEmail` from that
field, and only then does the platform enable Ingress: the guest ingress operator
publishes the `*.apps` Cloud DNS records and the platform stages the default
wildcard certificate via ACME DNS-01 delegation. `ingressEmail` is immutable, so
Ingress cannot be turned on after cluster creation.

In config-file mode, the presence of `serviceAccounts.ingress-op` decides whether
Ingress is enabled; `--enable-ingress` only asserts that the account is there and
fails otherwise. With `--setup-infra`, `--enable-ingress` creates the account and
enables Ingress in one step.

Role definitions live in `pkg/infra/iam/iam-bindings.json`. The `ingress-op` entry
matches [openshift/hypershift#9958](https://github.com/openshift/hypershift/pull/9958)
exactly; gcp-hcp-ctl differs only in keeping it out of the default create path
unless `--enable-ingress` is passed, while `iam destroy` always cleans it up.

`iam destroy` deletes every definition, including the optional ingress account,
whether or not it was created; missing service accounts are tolerated.

### Network Infrastructure for Hosted Clusters (`network`)

Create and destroy GCP network infrastructure including VPC networks, subnets,
Cloud Routers, Cloud NAT, and the worker firewall rule.

```bash
# Create network infrastructure for a cluster
gcphcpctl network create <infra-id>
gcphcpctl network create <infra-id> --vpc-cidr 10.1.0.0/24
gcphcpctl network create <infra-id> --output-file network-output.json

# Create for a cluster on a payload without CPO firewall code (CLI owns the rule)
gcphcpctl network create <infra-id> --version 5.0.0-ec.6

# Create for a 5.0.0+ cluster and let the control-plane-operator own the rule
gcphcpctl network create <infra-id> --version 5.0.0
gcphcpctl network create <infra-id> --no-firewall-rule

# Destroy network infrastructure for a cluster
gcphcpctl network destroy <infra-id>
gcphcpctl network destroy <infra-id> --yes    # skip confirmation prompt
```

All create operations are idempotent (safe to run multiple times). Destroy
operations delete resources in reverse dependency order and tolerate not-found
errors gracefully.

#### Worker firewall rule ownership

The control-plane-operator (CPO) owns the worker firewall rule
`<infra-id>-internal-cluster` from OpenShift 5.0.0 GA onwards. GCP-1221 shipped
in [openshift/hypershift#9640](https://github.com/openshift/hypershift/pull/9640)
and was backported to release-5.0 in
[openshift/hypershift#10096](https://github.com/openshift/hypershift/pull/10096),
so 4.x payloads and pre-GA candidates may have no CPO firewall code. For those
the CLI creates the rule. It matches CPO's desired state exactly, including the
ownership marker in its description, so CPO adopts it instead of reporting
`GCPFirewallOwnershipConflict`:

```json
{"hypershift.openshift.io/managed-by":"control-plane-operator","hypershift.openshift.io/infra-id":"<infra-id>"}
```

The decision follows the requested cluster version:

| Requested version | Behaviour |
| --- | --- |
| unset (`network create` only) | Create the rule. Safe: CPO adopts a marked rule. |
| pre-GA candidate, e.g. `5.0.0-ec.6`, `5.0.0-ec.7`, `5.1.0-ec.1` | Create the rule. A candidate's version number cannot prove the CPO firewall code is present; when it is, CPO adopts the marked rule. |
| `< 5.0.0` GA release (`4.x`) | Create the rule. These payloads have no CPO firewall code. |
| `>= 5.0.0` GA release | Create nothing; CPO is sole owner. |

`cluster create --setup-infra` passes its own `--version` into network setup, so
it follows the same table. Because every prerelease creates the rule, a cluster
built from a candidate payload always has one; use a `5.0.0`+ GA payload to
exercise CPO ownership at setup time.

`--no-firewall-rule` suppresses creation on `network create` regardless of the
version, for operators who know the cluster runs a 5.0.0+ GA payload.

The rule's ports are TCP `10250` and `9000-9999` plus the service node port
range, and UDP `9000-9999` plus the node port range and, for OVNKubernetes, the
Geneve port `6081`. The node port range defaults to `30000-32767` and can be
overridden with `--node-port-range` when the cluster uses a custom
`serviceNodePortRange`; the network type defaults to `OVNKubernetes` and can be
set with `--network-type`.

#### Prerequisites and teardown

* CPO needs `roles/compute.securityAdmin` to manage the rule. `gcphcpctl iam
  create` grants it, but **existing** clusters created before this role was
  added must re-run `gcphcpctl iam create <infra-id>`; otherwise the
  `GCPFirewallRulesReady` condition reports a permission failure indefinitely.
  This includes existing 5.0 clusters once they upgrade to a payload that
  carries the backport.
* Delete the HostedCluster before `network destroy`. Destroy removes both
  `<infra-id>-internal-cluster` and the legacy `<infra-id>-allow-kubelet` rule
  before the VPC, because GCP refuses to delete a network that a firewall rule
  still references. Removing the rule while CPO is still reconciling can leave
  the HostedCluster degraded.

The create output field `firewallRuleName` holds the created rule's name. It is
empty when no rule was created.

### Operational Debugging (`ops`)

Convenience wrappers that run Cloud Workflows to interact with GKE clusters
without direct cluster access (Zero Operator Access).

```bash
# Get resources (kubectl-style)
gcphcpctl ops get pods -n hypershift
gcphcpctl ops get nodes
gcphcpctl ops get deployments -n kube-system
gcphcpctl ops get hc -n clusters               # aliases: hc, hcp, np, deploy, svc, etc.

# Get raw JSON response (full Kubernetes API output)
gcphcpctl ops get pods -n hypershift -o json

# AI-powered pod analysis (uses Vertex AI to diagnose issues from logs/events)
gcphcpctl ops get pods my-pod -n hypershift --analyze

# Pod logs
gcphcpctl ops logs my-pod -n hypershift
gcphcpctl ops logs my-pod -n hypershift -c etcd --tail 50

# Describe resources
gcphcpctl ops describe pods my-pod -n hypershift
gcphcpctl ops describe deployment my-deploy -n kube-system

# Delete resources (pods, jobs, deployments)
gcphcpctl ops delete pods my-pod -n clusters-abc123
gcphcpctl ops delete pods my-pod -n clusters-abc123 --grace-period 0

# Expand PVC storage
gcphcpctl ops expand-volume data-etcd-0 -n clusters-abc123 --size 20Gi

# etcd operations
gcphcpctl ops etcd health -n clusters-abc123
gcphcpctl ops etcd status -n clusters-abc123
gcphcpctl ops etcd member-list -n clusters-abc123
gcphcpctl ops etcd defrag -n clusters-abc123
```

### Workflow Management (`ops wf`)

Direct Cloud Workflow management for arbitrary workflow execution.

```bash
# List deployed workflows
gcphcpctl ops wf list

# List execution history for a workflow
gcphcpctl ops wf list get --limit 5

# Run a workflow
gcphcpctl ops wf run get --data '{"resource_type": "pods", "namespace": "hypershift"}'

# Run async (returns immediately)
gcphcpctl ops wf run describe --data '{"resource_type": "pods", "name": "etcd-0"}' --async

# Check execution status
gcphcpctl ops wf status get <execution-id>

# Resume a paused workflow (callback)
gcphcpctl ops wf resume approval-flow <execution-id> --data '{"approved": true}'
```

## Configuration

Configuration priority: **CLI flags > environment variables > config file**.

For cluster and nodepool commands, set a public GCP region and environment to
discover the platform API endpoint. `cluster create` also discovers the OIDC
issuer. Explicit endpoint values take precedence over discovery, including
values in the config file.

```bash
gcphcpctl regions list --env integration
gcphcpctl cluster list --region us-central1 --env integration
gcphcpctl cluster create my-cluster --region us-central1 --env integration \
  --version 4.22.0-rc.5 --setup-infra --project my-project
```

| Flag | Env Var | Config Key | Description |
|------|---------|------------|-------------|
| `--project` | `GCPHCPCTL_PROJECT` | `project` | GCP project ID |
| `--region` | `GCPHCPCTL_REGION` | `region` | GCP region |
| `--environment` / `--env` | `GCPHCPCTL_ENVIRONMENT` | `environment` / `env` | Environment for endpoint discovery |
| `--output` / `-o` | - | `output` | Output format: `text`, `json`, `yaml` |
| `--v=N` / `-v=N` | `GCPHCPCTL_VERBOSITY` | `verbosity` | Nonnegative integer, default `0`; HTTP metadata at `6`, headers at `7`, JSON bodies at `8`, curl/timing at `9`, untruncated JSON at `10` |
| `--api-endpoint` | `GCPHCPCTL_API_ENDPOINT` | `api_endpoint` | Explicit platform API endpoint; overrides discovery |
| `--oidc-endpoint` | `GCPHCPCTL_OIDC_ENDPOINT` | `oidc_endpoint` | Explicit OIDC issuer base URL; overrides discovery |

Config file location: `~/.gcphcpctl/config.yaml`

### Endpoint discovery

`--env` selects the environment for endpoint discovery. Commands that target a
region also use `--region`. `--env` accepts a known environment name
(`integration`, `stage`, `production`) that maps to a discovery subdomain, or —
for a shared dev sector or an ephemeral CI run — the discovery subdomain itself,
e.g.:

```bash
gcphcpctl regions list --env integration
gcphcpctl regions list --env <infra-id>.dev
```

Discovered endpoints must be HTTPS under `gcp-hcp.devshift.net`. `role` and
`rolebinding` commands use the environment's global authorization endpoint, so
they do not need `--region` when that endpoint is available. In environments
still using regional discovery, they require `--region` to select a Platform API
endpoint.

**Precedence:** explicit endpoint flags, environment variables, and config values
win over discovery, in that order. Regional commands skip discovery when both
`--api-endpoint` and `--oidc-endpoint` are explicit; `role` and `rolebinding`
commands skip it with an explicit `--api-endpoint`. In either case, neither
`--env` nor `--region` is required.
For an environment without a discovery manifest, supply the endpoints explicitly.

## Project Structure

```
cmd/gcphcpctl/        Entry point for the gcphcpctl binary
pkg/
├── cli/              Root command, version, completion
├── cluster/          Cluster lifecycle commands (create, get, list, delete, login)
├── nodepool/         Nodepool commands (create, get, list, scale, upgrade, delete)
├── auth/             Authentication and token management
├── platformapi/      Platform API client
├── discovery/        Endpoint discovery manifest client and resolver
├── httpdebug/        Invocation-scoped, redacted HTTP metadata tracing
├── regions/          List regions advertised by discovery
├── infra/
│   ├── iam/          IAM infrastructure orchestration and CLI commands
│   └── network/      Network infrastructure orchestration and CLI commands
├── ops/              Operational commands (extractable as plugin)
│   ├── wf/           Workflow management subcommands
│   ├── companion/    AI-powered pod analysis (Vertex AI)
│   └── pam/          Privileged Access Manager commands
├── gcp/
│   ├── iam/          Pure GCP IAM API client wrappers
│   ├── networking/   Pure GCP Compute networking API client wrappers
│   ├── workflows/    Cloud Workflows API client
│   ├── auditlog/     Cloud Audit Log client
│   ├── cloudrun/     Cloud Run API client
│   └── pam/          Privileged Access Manager API client
├── config/           Config file loading
└── output/           Table and JSON output formatting
hack/workflows/       Cloud Workflow YAML definitions
```

## Development

```bash
make build    # Build bin/gcphcpctl
make test     # Run unit tests
make lint     # Run go vet
make clean    # Remove build artifacts
```

### Prerequisites

- Go 1.25+
- Google Cloud API commands (`iam`, `network`, `ops`) use Application Default
  Credentials (ADC). For local user credentials, run
  `gcloud auth application-default login`; supported service-account or
  external-account credentials can also be supplied through ADC.
- Platform API commands (`cluster`, `nodepool`) use service-account ADC or
  external-account ADC with service-account impersonation for identity tokens.
  With user ADC or no ADC, they instead use the active gcloud session; run
  `gcloud auth login` if needed. ADC login alone does not establish that session.
- Cloud Workflows deployed in the target project/region

### Dependency versions

The Gecko `platform-api` and `orlop` modules, `golang.org/x/exp`, and
`google.golang.org/genproto` (including its `googleapis/*` submodules) have no
applicable stable module tags. Their Go pseudo-versions are intentional
exceptions to the preference for stable tagged dependencies: each identifies a
fixed upstream commit rather than a moving branch. Keep the two Gecko modules
pinned to the same reviewed commit and commit `go.mod` and `go.sum` together.
This exception does not apply to tagged prerelease dependencies or replace
compatibility and vulnerability review.

## Architecture

The CLI has the following command categories:

- **Cluster lifecycle commands** (`cluster`): Create, inspect, list, delete, and
  login to clusters via the platform API server. The `cluster create` flow supports
  two modes: assembling from pre-provisioned IAM and network config files, or
  automatic infrastructure provisioning via `--setup-infra`. The `cluster login`
  command configures a kubeconfig context with gcloud exec-based authentication
  by resolving the cluster's API endpoint from the platform API status data. Cluster
  lookup supports both name and ID.

- **Nodepool commands** (`nodepool`): Create, inspect, list, scale, and delete
  nodepools within clusters. Nodepools share the same authenticated client setup,
  output formatting (`text`/`json`/`yaml`), and name-or-ID resolution patterns
  as the cluster commands.

- **Infrastructure commands** (`iam`, `network`): Provision and tear down GCP
  resources for HyperShift clusters. These live under `pkg/infra/` for
  orchestration logic and `pkg/gcp/` for pure GCP API client wrappers. The
  separation keeps API clients reusable and side-effect-free while command
  orchestration handles retries, ordering, and user interaction.

- **Operational commands** (`ops`): Debug and remediate running clusters via
  Cloud Workflows (Zero Operator Access pattern). The `ops` subtree is
  self-contained under `pkg/ops/` with no dependencies on `pkg/cli/`, allowing
  extraction into a standalone plugin binary (`gcphcpctl-ops`). A stub entry
  point exists at `cmd/ops/main.go` for when that separation is needed.

All commands inherit global `--project`, `--region`, and `--environment` flags
from the root command. Cluster and nodepool commands require either an explicit
platform API endpoint or a discoverable region and environment. Configuration
follows the priority: CLI flags > environment variables > config file.

## Related Repositories

- [gcp-hcp](https://github.com/openshift-online/gcp-hcp) - Design decisions and architecture
- [gcp-hcp-infra](https://github.com/openshift-online/gcp-hcp-infra) - Terraform infrastructure and ArgoCD configuration

### Access management

Access-management commands use the public Platform API and the customer GCP
project selected by `--project`, `GCPHCPCTL_PROJECT`, or configuration as their
namespace. Selecting a project does not grant authority there. Initial
`service-admin` bootstrap is handled by activation/Marketplace, not this CLI.

```bash
# Create a custom permission bundle.
gcphcpctl --project customer-project role create limited-operations \
  --permission cluster.get --permission nodepool.get

# Replace the COMPLETE permission set; omitted permissions are removed.
gcphcpctl --project customer-project role update limited-operations \
  --permission cluster.get --permission nodepool.get --permission nodepool.list

# Grant one user a platform role or a custom role, using independent bindings.
gcphcpctl --project customer-project rolebinding create alice-viewer \
  --subject alice@example.com --platform-role cluster-viewer
gcphcpctl --project customer-project rolebinding create alice-limited \
  --subject alice@example.com --role limited-operations

# Audit grants, including full objects in JSON or YAML.
gcphcpctl --project customer-project rolebinding list --subject alice@example.com
gcphcpctl --project customer-project rolebinding get alice-viewer -o yaml
gcphcpctl --project customer-project role list -o json
gcphcpctl --project customer-project role get limited-operations

# Revoke ONLY this named grant; other bindings remain effective.
gcphcpctl --project customer-project rolebinding delete alice-viewer --confirm
```

Create never overwrites an existing name. Role update uses GET followed by PUT,
retaining resourceVersion and metadata; conflicts are returned without retry.
Bindings continue to reference the updated Role. Deleting a Role with
`role delete <name> --confirm` does not delete referencing bindings, which can
remain unresolved. PlatformRole management and bulk/cross-namespace changes are
not supported. A namespace service-admin may deliberately grant any role,
including `cluster-admin` to themselves; the server enforces authorization.

Email normalization preserves local-part case, normalizes Unicode to NFC, and
lowercases the domain. Subject filtering uses this exact canonical match.

Successful mutations indicate API acceptance, not globally effective access.
Authorization changes may take a moment to propagate globally. The success note
is on stdout for text and stderr for JSON/YAML, keeping structured stdout
parseable. Structured deletion reports kind, name, namespace, and `accepted`,
not a fabricated deleted object or complete principal revocation.

#### RoleBinding conditions

A condition is a **Cedar expression body**, not a complete `permit` policy.
It restricts only the grant on that binding; other bindings can independently
grant access. Omitting `--condition` on create leaves it absent. An explicit
empty string, or a whitespace-only expression, is unconditional. The CLI
passes the exact value through without parsing or trimming it. The API validates
expressions: maximum 4096 characters; `Namespace::` entity references and
additional Cedar policy statements are rejected. Invalid input is reported as
`invalid request` without server diagnostics. Missing attribute paths fail
closed; use `has` guards before testing optional fields. For the language
itself, use the official [Cedar operators and expression reference](https://docs.cedarpolicy.com/policies/syntax-operators.html)
rather than treating the examples below as a complete language guide.

```bash
# Omitted, explicitly unconditional, and conditioned grants.
gcphcpctl --project customer-project rolebinding create viewer \
  --subject alice@example.com --platform-role cluster-viewer
gcphcpctl --project customer-project rolebinding create unrestricted \
  --subject alice@example.com --role limited-operations --condition ''
gcphcpctl --project customer-project rolebinding create regional-admin \
  --subject admin@example.com --platform-role cluster-admin \
  --condition '(context.resourcePlural == "clusters" && context.spec.platform.gcp has region && context.spec.platform.gcp.region == "us-central1") || (context.resourcePlural == "nodepools" && context.spec.platform.gcp has zone && context.spec.platform.gcp.zone like "us-central1-*")'

# Restrict a grant to clusters whose names start with "bob".
gcphcpctl --project customer-project rolebinding create bob-viewer \
  --subject alice@example.com --platform-role cluster-viewer \
  --condition 'context.resourcePlural == "clusters" && context.resourceName like "bob*"'

# Replace or clear a condition without changing the subject or role reference.
gcphcpctl --project customer-project rolebinding update bob-viewer \
  --condition 'context.resourcePlural == "clusters" && context.resourceName like "test*"'
gcphcpctl --project customer-project rolebinding update bob-viewer --condition ''

# One or several fields may be changed in the same atomic API request.
gcphcpctl --project customer-project rolebinding update viewer --subject bob@example.com
gcphcpctl --project customer-project rolebinding update viewer --platform-role cluster-viewer
gcphcpctl --project customer-project rolebinding update viewer --role limited-operations
gcphcpctl --project customer-project rolebinding update viewer \
  --subject bob@example.com --role limited-operations --condition ''
```

Update requires at least one flag and preserves omitted fields; either role flag
switches the reference kind and name. This differs from `role update`, which
replaces the complete permission set. Clearing with `--condition ''` sends an
empty string without deleting the binding. The server may retain `"condition":
""` in JSON, distinct from a binding that never had the field. A condition-only
update still revalidates the role reference and can fail if the custom Role was
deleted. Updates use one JSON merge PATCH; conflicts are reported without retry.
Concurrency guarantees depend on the backend. A successful response is API
acceptance, not immediate or global enforcement.

`rolebinding list` displays an escaped, single-line condition preview, limited
to 40 Unicode code points plus `...` when truncated. `get`, `create`, and
`update` text output print the full copyable `--condition` argument on its own
line. Copy that argument, not its label. Normal text uses shell single quotes;
terminal controls use ANSI-C quoting supported by Bash and Zsh. NUL bytes cannot
be represented in shell arguments. JSON and YAML retain the complete returned
resource and condition rather than the preview.

The GCP HCP request context exposes:

| Field | Meaning |
|---|---|
| `context.resourcePlural` | Target resource type, such as `clusters`, `nodepools`, `roles`, or `rolebindings`. |
| `context.resourceName` | Target object's name, when available. |
| `context.method` | Raw HTTP method; list and individual reads both use `GET`. |
| `context.spec` | Target resource's public specification, not necessarily the RoleBinding that holds the condition. |

Examples of resource-specific paths are `context.spec.platform.gcp.region` for
clusters and `context.spec.platform.gcp.zone` for nodepools. `PATCH` and `PUT` are
distinct method values. The regional example guards both
the resource type and optional region/zone attributes. Do not assume arbitrary
metadata/status fields or that a cluster-name condition grants access to child
nodepools. Evaluation uses the request object for create, the stored object for
get/delete, and both stored and resulting objects for PUT/PATCH.

**Avoid access-management lockout.** A condition that enumerates resource types
denies every type it does not name. If the bound role grants `role.*` or
`rolebinding.*`, a condition must include `roles` and `rolebindings` to retain
those grants. The regional example is appropriate for `cluster-admin`, which
has cluster and nodepool permissions, but not `service-admin`, which grants
access-management permissions instead: leave the latter unconditional or use a
condition applicable to roles and rolebindings. Keep a separate bootstrap grant.
For a custom Role combining cluster and access-management permissions, a
condition can exempt access management while restricting clusters:

```bash
--condition '(context.resourcePlural == "roles" || context.resourcePlural == "rolebindings") || (context.resourcePlural == "clusters" && context.spec.platform.gcp has region && context.spec.platform.gcp.region == "us-central1")'
```

#### Optional Cedar authoring tools

The upstream [Cedar playground](https://cedarpolicy.com/) can help you experiment
with policies and sample authorization requests. For offline syntax checking,
versions of the optional [Cedar CLI](https://github.com/cedar-policy/cedar/tree/main/cedar-policy-cli)
that support `check-parse --expression` can parse an expression directly:

```bash
cedar check-parse --expression 'context.resourcePlural == "clusters" && context.resourceName like "bob*"'
```

Parsing checks syntax, not whether fields exist in GCP HCP or whether the grant
has the intended effect. Schema-based validation requires an appropriate schema;
evaluation needs representative request data. Upstream tool/language versions
can differ from the deployed server, and generic tools do not enforce HCP-specific
constraints such as the prohibition on `Namespace::` references. Do not paste
sensitive operational data into public tools. These tools are optional and are
not gcphcpctl dependencies; the Platform API remains authoritative for acceptance.

#### Manual RoleBinding condition acceptance (CLI)

Use a disposable customer project and uniquely named test-owned resources, with
an existing administrator authorized to manage bindings. A synthetic subject is
sufficient for these API-persistence checks; it is not enforcement evidence.
Confirm the selected write endpoint accepts mutations (use a leader region when
leader/follower routing is enabled). Never alter bootstrap or unrelated grants.

1. Create bindings referencing both a PlatformRole and a custom Role. Cover
   omitted, explicitly empty, and non-empty conditions; GET each binding to check
   whether the API retains the condition key and its exact value, including
   whitespace and newlines. Inspect text, JSON, and YAML output.
2. PATCH a binding just created and independently read back. Replace its condition,
   then GET it again to verify the public gateway exposes the PATCH route, the
   expression persists unchanged, and UID, unrelated metadata/spec, subject, and
   role reference are preserved. A PATCH 404 on that known-existing binding is
   not evidence of a normal missing-resource case; investigate routing.
3. Clear the condition using `--condition ''`, then GET it. Verify identity and
   omitted fields remain intact; record whether the API retains an empty string
   or removes the condition key. Do not infer enforcement from this read-back.
4. Update subject and role reference independently, including Role/PlatformRole
   switches, then perform a combined update. Read back each result to verify
   supplied values change together and omitted fields and identity are preserved.
5. Submit an invalid condition on create and in a combined update. Verify safe
   errors, no created binding for a rejected create, no success notice, and an
   unchanged existing binding after a rejected update. Also check missing-update
   not-found, create conflict, and local rejection when no update flag is supplied.
6. Verify list previews are escaped/truncated while GET and JSON/YAML preserve the
   complete condition. Round-trip a full-detail argument using controlled test
   values; do not execute untrusted returned text as shell code.
7. Delete only resources whose successful creation and identity were confirmed.
   Verify test resources are absent and pre-existing grants are unchanged.

Record API acceptance and persisted values separately from authorization behavior.
Cedar enforcement is owned by [GCP-1031](https://redhat.atlassian.net/browse/GCP-1031)
and server-side validation/e2e coverage, not this CLI condition-management checklist.
The broader access-management regression checks below are separate from it.

#### Manual access-management acceptance

Use a disposable customer project with a bootstrapped service-admin, a separate
user principal, and a second project for namespace-isolation checks. Confirm the
deployment exposes public `roles`/`rolebindings` routes and enables Cedar before
running these tests. Never delete bootstrap bindings or revoke the sole admin.

1. Create a custom Role and grants as above; inspect list/get in text, JSON and
   YAML. Repeat a create name and verify conflict without overwrite.
2. As the separate viewer, poll a safe read every 5 seconds for up to 2 minutes;
   verify reads become permitted and writes remain denied. Record acceptance and
   observed convergence separately; one replica is not proof of global convergence.
3. Update a custom Role in place and verify omitted permissions eventually stop
   working and new permissions work, without changing the binding identity.
4. Create two independent grants for the principal, delete one by name, and
   verify the other still works. Delete the final relevant grant and observe
   eventual denial using the same bounded polling window.
5. Verify a viewer cannot manage access resources and project-A grants do not
   authorize project-B operations. On disposable resources, verify service-admin
   can deliberately bind cluster-admin to themselves.
6. Submit a stale-resourceVersion Role PUT through an integration harness and
   verify conflict; verify invalid permissions/references produce safe errors.
7. Clean up only test-owned bindings and Roles with confirmed named deletes.

If convergence is not observed within the bounded window, record the timeout
rather than claiming success. Live testing requires explicit test identities and
project selection; unit tests do not use live credentials.

### Discover platform roles

```bash
gcphcpctl platformrole list --env integration --region us-central1
gcphcpctl platformrole get cluster-viewer --env integration --region us-central1
gcphcpctl platformrole get service-admin --api-endpoint https://API_HOST -o yaml
gcphcpctl platformrole list --env integration --region us-central1 -o json
```

All authenticated users can discover system-managed PlatformRoles and their
complete permission sets, without a RoleBinding or additional discovery grant.
The commands are read-only and always use platform-scoped public API paths.
Project values from `--project`, `GCPHCPCTL_PROJECT`, or config are accepted but
ignored; they do not filter the catalog. Environment and region still select
the service instance. Namespaced commands such as `role` and `rolebinding`
continue to require a project.

Lists aggregate up to 100 pages. Repeated continuation tokens or a catalog
requiring more pages return an error without partial output.

An explicit API endpoint from flag/environment/config overrides discovery and
works without an OIDC issuer or a discovery request. Otherwise `--env` and
`--region` resolve the API endpoint through the normal discovery manifest.
List text shows NAME, PERMISSIONS (count), and AGE; get text shows every
permission. JSON/YAML retain the public Kubernetes resource shape and full
permissions, but item metadata is minimized to name and creation timestamp
(no managed fields, GitOps annotations, labels, or internal metadata).

The server and ESPv2 Endpoints configuration must both support the new routes.
401/403/404 use the shared fixed errors (`not authenticated`, `permission denied`,
`not found`); the CLI does not infer a missing grant or fall back to the private
API. Role definitions continue to be managed privately through Helm.

Discovery uses the public PlatformRole types from the Gecko API SDK. Existing
upgrade-policy commands keep their Cluster maintenance behavior. The public
server and gateway still need the PlatformRole discovery endpoints.
