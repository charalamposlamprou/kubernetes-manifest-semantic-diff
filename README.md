# Kubernetes Manifest Semantic Diff

See what a Helm or Kustomize pull request changes in the rendered Kubernetes objects. One PR comment leads with what needs a careful look, lists what changed and where, and keeps the full diffs collapsed below. Identical changes across environments collapse into one row, and Secret values are redacted. For example, changing a production Helm value from `100m` to `250m` appears as a CPU request change for that application and environment. Reformatting the values file produces a clean review. [See a review on GitHub](https://github.com/charalamposlamprou/test-argocd/pull/3#issuecomment-7171238835)

## GitHub Actions setup

Choose one of the two examples and save it as **`.github/workflows/manifest-diff.yaml`** in the repository that holds your manifests. Both publish the same PR review. The publisher verifies this exact workflow path before commenting.

### Use as a reusable GitHub Actions workflow

Use this option to keep the review jobs in this project. Your repository calls them with one job-level `uses` entry. To upgrade, change the commit SHA after `@`. Each release on the [Releases page](https://github.com/charalamposlamprou/kubernetes-manifest-semantic-diff/releases) lists its changes and its commit SHA. Pin that SHA rather than the tag, because a tag can be moved. [Complete caller YAML](examples/consumer-workflow.yaml)

```yaml
name: Kubernetes manifest review

on:
  pull_request_target:
    types: [opened, reopened, synchronize]

permissions: {}

jobs:
  review:
    permissions:
      contents: read
      actions: read
      pull-requests: write
    uses: charalamposlamprou/kubernetes-manifest-semantic-diff/.github/workflows/manifest-diff.yaml@9dcb81a1e2602edf96adfc006021a54cea54fcbf # v1.1.0
```

### Run the compare and publish jobs in your own workflow

Use the standalone example when you want to maintain the job definitions in your repository. Copy the **entire file**, including both jobs. The `compare` job checks out the engine, renders your PR’s base and head revisions, and uploads the redacted report. The `publish` job checks out the publisher, verifies that report, and updates the PR comment. Both trusted checkouts use the same `ENGINE_SHA`. When upgrading, update that pin and review changes to the example’s steps. [Complete standalone YAML](examples/standalone-workflow.yaml)

### Run your first review

1. Enable GitHub Actions. For the reusable option, allow the repository to call this public workflow. Both options use GitHub-hosted Ubuntu runners and the built-in `GITHUB_TOKEN`. Comparison needs read access to the repository. Publication reads the run artifact and writes the PR comment.
2. Merge the workflow into your default branch. The engine discovers local Helm charts and Kustomize overlays automatically. To supply environment-specific Helm values or select particular overlays, add a root inventory. [Configure the deployment inventory](#configure-the-deployment-inventory)
3. Open a pull request that changes a chart, values file, or overlay. The bot posts the rendered changes and updates the same comment on subsequent pushes. A render error identifies the affected target and fails the check.

## How a review works

```mermaid
flowchart LR
    E[Trusted PR target event] --> B[Exact base SHA]
    E --> H[Exact head SHA]
    B --> I[Independent target inventories]
    H --> I
    I --> K[Offline Kustomize build]
    I --> T[Offline Helm template]
    K --> D[Resource identity and field comparison]
    T --> D
    D --> A[Redacted structured artifact]
    A --> V[Separate publisher verifies run, artifact and current PR]
    V --> C[Create or update one comment]
```

The review workflow runs on opened, reopened and synchronize events. Each target renders independently on both sides. Up to four renders run at once, each in its own container with its own CPU, memory and process limits; results are compared in a fixed order, so the review is the same however they finish. A missing target counts as an inventory change, even if it renders zero objects. A failed target contributes a diagnostic and no resource counts. Other successfully rendered targets can still report changes. A configuration error invalidates the inventory comparison. The publishing job marks incomplete comparisons as failed after posting the diagnostic.

The comment is risk-first. Errors appear in a caution box at the top, followed by a warning box for changes that deserve a second look, a table of what changed and where, and one collapsed section with the full diffs by environment. A change that is identical in several environments is one row with every place that has it.

### What triggers a warning

- Security changes anywhere: Secrets, RBAC objects, NetworkPolicies and admission webhook configurations that are added, removed or changed, plus changes to `securityContext`, host namespace fields, `serviceAccountName`, `automountServiceAccountToken` and `hostPath` volumes.
- New workloads that run a privileged container, allow privilege escalation, use the host network, PID or IPC namespace, or mount a `hostPath` volume.
- A drop in replicas, or in a container's CPU or memory requests or limits, in a production environment.
- Removed resources, including every resource of a removed target. When a workload switches from one generated ConfigMap or Secret name to another, the old object is not reported as a removal; the switch shows as one "content changed (new generated name)" row, and a Secret switch is still a security warning.

Fields matched by `sensitivePaths` still raise these warnings, but the warning shows `[redacted]` instead of their values.

An environment counts as production when its label is listed in `productionEnvironments` (default `prod` and `production`, compared case-insensitively). For automatically discovered targets, a `prod` or `production` path segment also counts. The effective set is the union of both revisions, so a pull request can add production environments but cannot remove them.

## Try the sample

Use Python 3.12 or newer and install Helm **4.1.1** and Kustomize **5.8.1** on your path. The native mode in this example is for trusted local trees. Outputs go to stdout. Raw renderer diagnostics stay private.

```sh
git clone https://github.com/charalamposlamprou/kubernetes-manifest-semantic-diff.git
cd kubernetes-manifest-semantic-diff
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
base=$(mktemp -d)
git archive HEAD | tar -x -C "$base"
git apply examples/review.patch
manifest-diff --native "$base" .
git apply -R examples/review.patch
```

The patch changes the production backend's replica count and image tag, and the production payments container's CPU request. Development and staging use the same bases and retain their original settings. All Secret inputs in the samples are deliberately fictitious.

For isolated rendering, run `bash ci/build-renderers.sh` on a Linux amd64 Docker host. Pass two exported revision directories without Git metadata to `manifest-diff BASE_DIR HEAD_DIR`. The default mode uses the locally built scratch image. Each invocation receives one read-only revision mount, a bounded memory-backed temporary directory, and no network. Use clean exports for local comparisons, especially when working directories might contain credentials.

## Configure the deployment inventory

Place `.manifest-diff.yaml` at the root. Target names are stable comparison keys. Set `application` and `environment` to group a review. The default application label is the target name. The default environment is `default`.

```yaml
version: 1
sensitivePaths:
  - /metadata/annotations/example.com~1credential
  - /spec/template/spec/containers/*/env/*/value
targets:
  - name: backend-production
    type: kustomize
    application: backend
    environment: production
    path: examples/backend/overlays/production

  - name: payments-production
    type: helm
    application: payments
    environment: production
    chart: examples/payments
    release: payments
    namespace: production
    values:
      - examples/payments/values.yaml
      - examples/environments/production/payments.yaml
    kubeVersion: "1.32.0"
    apiVersions: [networking.k8s.io/v1]
    clusterScoped: [platform.example.com/Region]
```

| Option | Behavior |
|---|---|
| `type`, `name` | Required. Choose `helm` or `kustomize` and a unique stable name. |
| `chart`, `path` | Repository-relative chart or kustomization directory respectively. |
| `values` | Repository-relative files, in override order. Later files win. |
| `release`, `namespace` | Helm defaults to the target name and namespace `default`. For both tools, namespace supplies the comparison namespace when a namespaced object omits one. Kustomize namespace transformations belong in the kustomization. |
| `kubeVersion`, `apiVersions` | Helm capability inputs. Default Kubernetes version is `1.32.0`. API entries extend Helm's built-in capabilities. |
| `clusterScoped` | Target-local `group/Kind` entries for external cluster-scoped CRDs. CRDs included in the render supply their own scope. |
| `sensitivePaths` | Absolute JSON pointers into individual objects. A segment of `*` matches one key or list index. Use `~1` for a literal slash and `~0` for a tilde. The policy is the union of both revisions. |
| `productionEnvironments` | Environment labels treated as production for scale-down warnings. Defaults to `prod` and `production`. Either revision can add labels; neither can remove the other's. |
| `targets: []` | An explicitly empty inventory. Automatic discovery stays disabled. |

Without a config, discovery looks for `kustomization.yaml`, `kustomization.yml`, `Kustomization`, and `Chart.yaml`. It follows local Kustomize resource/base/component references to exclude referenced bases, excludes components as standalone targets, and skips library and vendored Helm subcharts. Disjoint deployable roots become separate targets. Overlapping roots, name collisions, cycles, and competing kustomization filenames require an explicit selection or a repository fix. Declare an inventory when a repository also contains independent examples, fixtures or charts that should stay out of deployment reviews. Renaming a target appears as a removal and an addition.

## Renderer and comparison behavior

- Kustomize uses its built-in generators, components, patch and transformation pipeline with root-only load restrictions. Local directory references between overlays and bases work. Generator suffixes and updated consumer references are visible in the diff.
- Helm renders local charts, vendored dependencies in `charts/`, CRDs and hook definitions. No hook runs. Vendor dependencies before committing and supply fixed capability inputs. Two consecutive Helm renders must agree after mapping and document ordering are normalized. Templates depending on the clock, random values or live lookups are unsuitable for reproducible reviews.
- Resources match within each target by API group, kind, effective namespace and name. The complete API version participates in comparison. A same-group served-version migration appears as an `apiVersion` field change. A group or kind migration appears as removal and addition. Duplicate logical identities fail that target. Core `v1/List` objects expand into their members.
- Built-in cluster kinds and rendered CRD scope control namespace handling. For an external custom kind with no scope declaration, the engine assumes namespaced scope. Explicit namespaces on known cluster-scoped objects fail validation.
- Mappings and resource document order are insignificant. Named regular containers, volumes and named Service ports match by name. Init containers and environment entries match by name and report relative order changes. Their execution or expansion can depend on order. Duplicate or missing list keys fall back to positional comparison. Commands, arguments, CR lists and other unclassified lists compare positionally. Kubernetes quantity spellings, equivalent RBAC rule formulations and schema defaults can therefore produce review differences.
- Secret `data` and `stringData` values and a Secret's last-applied annotation are protected in memory before the report is built. Changed fields show `[redacted]` on both sides. Secret key names, object identity and resource counts remain reviewable. A repeated known sensitive literal in another displayed field is also suppressed. Any field containing such a literal, however short, is redacted. A short value such as `1` can therefore hide unrelated changes. Prefer longer Secret values. Apply explicit paths to application-specific credentials. A transformed credential intentionally placed into an unrelated public field requires its own redaction policy.

## Trust and permissions

| Job | Token permissions | Inputs and responsibilities |
|---|---|---|
| Compare | `contents: read` | Check out trusted engine code and exact PR snapshots separately. Verify both checkout SHAs, detach Git metadata, and run the engine from the trusted directory. |
| Publish | `contents: read`, `actions: read`, `pull-requests: write` | Fetch the trusted publisher and one exact same-run artifact. Verify run, attempt, workflow path/ID, repository, artifact ID/name, SHA-256 digest, PR number, base/head SHAs and current open PR. |
| Engine tests | `contents: read` | Test pull requests, main pushes and manual dispatch without secrets or write access. |

There are no PR-controlled shell fragments, Helm plugins, post-renderers, dependency downloads, external Kustomize plugins, repository scripts or cluster credentials in the rendering path. The scratch image contains two checksum-pinned binaries. Docker drops capabilities, disables its log driver, caps CPU, memory, processes and runtime, and gives the non-root user a read-only root filesystem. Rendered stdout is bounded and processed in memory. Stderr is discarded because renderer errors can quote Secrets.

Only the versioned redacted JSON envelope is uploaded, with one-day retention. The publisher reads a single bounded `report.json` ZIP member in memory, validates the schema, builds bounded Markdown itself and encodes untrusted text. It never extracts to a filesystem. The workflow serializes runs per PR, skips superseded heads, and updates only comments owned by the GitHub Actions bot with the exact marker. User-authored lookalikes are left alone. Repeated execution with an identical body needs no write.

## Example review

Applying `examples/review.patch` produces the review below. Scan the table to find the application and environment you own, then expand that environment under **Full diffs** for the rendered change. This example only raises replicas, so it shows the all-clear line instead of a warning box. A scale-down, a security change or a removal would add a warning box above the table.

### Kubernetes manifest review

**2 resources changed** · 2 apps · 1 environment

✅ No risky changes found.

| What changed | Where |
|---|---|
| Replicas 3 → 4 | <code>backend</code> · <code>production</code> |
| Container image ghcr.io/example/backend&#58;1.0.0 → ghcr.io/example/backend&#58;1.1.0 | <code>backend</code> · <code>production</code> |
| CPU and memory: CPU 100m → 250m | <code>payments</code> · <code>production</code> |

#### Full diffs

<details><summary><code>backend</code> · <code>production</code> · 1 resource</summary>

**Modified · <code>Deployment.apps</code> / <code>production</code> / <code>backend</code>**

```diff
--- a/rendered/backend-production/production/Deployment.apps/backend.yaml
+++ b/rendered/backend-production/production/Deployment.apps/backend.yaml
@@ -4,7 +4,7 @@
   name: backend
   namespace: production
 spec:
-  replicas: 3
+  replicas: 4
   selector:
     matchLabels:
       app: backend
@@ -23,7 +23,7 @@
         envFrom:
         - configMapRef:
             name: backend-settings-hf678c7m2b
-        image: ghcr.io/example/backend:1.0.0
+        image: ghcr.io/example/backend:1.1.0
         name: backend
         ports:
         - containerPort: 8080
```

</details>

<details><summary><code>payments</code> · <code>production</code> · 1 resource</summary>

**Modified · <code>Deployment.apps</code> / <code>production</code> / <code>payments</code>**

```diff
--- a/rendered/payments-production/production/Deployment.apps/payments.yaml
+++ b/rendered/payments-production/production/Deployment.apps/payments.yaml
@@ -30,5 +30,5 @@
             cpu: 500m
             memory: 256Mi
           requests:
-            cpu: 100m
+            cpu: 250m
             memory: 128Mi
```

</details>

Errors appear in a caution box above everything else, and failed targets are excluded from resource counts. Protected fields stay redacted. When details exceed the comment limit, the table is kept if it fits. Truncated artifacts show totals and a limit notice.

## Development and validation

```sh
python -m pip install --require-hashes -r ci/dev.lock
ruff check .
ruff format --check .
pytest --cov=manifest_diff --cov-report=term-missing
actionlint
python -m build
```

Install `build` separately for the optional package build. Tests invoke the pinned native Helm and Kustomize executables and exercise embedded chart dependencies, hooks, CRDs, overlays, ordered values, discovery, normalization, redaction, artifact validation, comment reconciliation, and an exhaustive 28-point requirements matrix. CI additionally runs the Docker production path and checksum-verified actionlint 1.7.12. Regenerate dependency locks using `uv pip compile --universal --python-version 3.12 --generate-hashes` on the respective `.in` files.

The [integration tests](tests/test_integration.py) exercise real charts and overlays. The [behavior matrix](tests/test_coverage_matrix.py) covers 28 review scenarios, and the [publisher tests](tests/test_publish.py) cover artifact provenance and comment updates.

## Troubleshooting and limits

| Symptom | Check |
|---|---|
| Incomplete comparison | The report identifies the revision and target or inventory. Validate local paths and syntax. For a trusted checkout, run the corresponding pinned renderer privately to inspect its detailed error. |
| Helm dependency missing | Commit the dependency archive or unpacked dependency chart under the parent chart's `charts/` directory. |
| Unexpected namespace or CR identity | Set the target namespace, include its CRD, or declare the external cluster-scoped kind. Manifests using only `generateName` lack a stable identity and fail comparison. |
| Publisher fails | Verify Actions and PR permissions, artifact availability, the workflow filename, trusted checkouts and current PR revisions. Rerun the full workflow to produce a fresh attempt-bound artifact. |
| Discovery includes an example | Declare deployment targets explicitly. Deployment intent cannot be inferred from arbitrary repository layout. |
| Review is abbreviated | A comment is capped below 60,000 UTF-8 bytes. Details are bounded to 512 resource records, 256 field records per resource and a shared text budget. Counts still cover successful targets. Split a large review by application. |
| Input rejected | Keep revisions within 60,000 inventory entries, 128 targets, 8 MiB of rendered output per invocation, 60 seconds per render and bounded YAML depth/node count. Use JSON-compatible YAML with unique string keys and expanded aliases. Visible repository-relative config paths keep untrusted input inside its snapshot. |

These are offline rendered comparisons. Live admission mutation, server-side defaulting and conversion, cluster-specific API schemas, controller reconciliation, runtime drift, and external secret resolution can change the applied result. A periodic Helm value can also agree across two quick renders and vary later. Independent targets can intentionally contain the same resource. Counts are per target. Offline diffing does not establish whether a deployment will succeed.
