# Review comment redesign: risk first, each change once

## Intent

A reviewer opens a PR and wants to know two things within seconds: what the PR does, and whether anything needs a careful look. Today's comment answers that poorly. On test-argocd PR #3 it runs 430 lines with 13 collapsible sections for about four real decisions. A change that is identical in all six environments is printed six times, and each resource shows both a field table and a diff of the same edits.

The new comment leads with risk, then lists each distinct change once with the places it applies. Full diffs stay available but collapsed.

## Goals

- Answer "what changed" in a short table where identical changes across targets collapse into one row.
- Put risky changes in a GitHub warning box at the top, using the user's definition of risk (below).
- Keep every existing safety property: redaction, untrusted-text encoding, size limits, schema validation by the publisher.

## Non-goals

- No change to rendering, resource matching, or field comparison.
- No interactivity or styling beyond what GitHub comment Markdown supports.
- No quantity normalisation in the field diff itself (only in the risk check).

## Anti-goals

- A warning box that fires on routine changes. People stop reading it.
- A PR being able to suppress its own warnings.
- Any path where a Secret value, or a literal that redaction would have hidden, appears in the warning box or summary table.

## Constraints

- Output is GitHub comment Markdown with only the HTML it already allows (`<details>`, `<code>`, tables). GitHub alert blocks (`> [!WARNING]`, `> [!CAUTION]`) are allowed and render as coloured boxes.
- The comment stays under the existing 60,000-byte cap. Truncation behaviour stays.
- `report.py` and `publish.py` stay standard-library only. The publisher validates every artifact field it renders.
- Compare and publish jobs run the same engine SHA, so the artifact format may change. Artifacts have one-day retention, so no backward-compatibility path is needed. Bump the envelope `version` to 2.

## Approaches considered

1. **Everything in `report.py`.** Group and classify from the report's field rows alone. Rejected: the report does not know which environments are production (that comes from config), and its field values are display strings, so unit-aware comparisons would be guesswork.
2. **Risk in the engine, layout in `report.py`** (chosen). The engine already has the parsed config and the raw values. It computes structured risk entries and adds them to the report. `report.py` validates them, groups changes, and renders the layout.
3. **A separate risk pass in the publisher.** Rejected: the publisher sees only the artifact and must stay minimal and privileged.

The user picked layout A (risk first, each change once) from three mockups, over an environment grid and a trimmed version of today's layout. The user handed the build approach to Claude, who chose approach 2.

## Comment layout

Top to bottom:

```
<!-- marker -->
### Kubernetes manifest review
13 resources changed · 2 apps · 6 environments · head 9ba30f8

> [!CAUTION]                       ← only when there are errors
> Comparison incomplete. Failed targets are excluded:
> - head / wallet-prod — kustomize: Renderer failed…

> [!WARNING]                       ← only when there are risk entries
> Needs a careful look
> - Security: new Secret payment-api-credentials · payment · prod
> - Scale down: replicas 4 → 2 · payment · prod
> - Removed: Service wallet-api · wallet · staging

**Target inventory** (unchanged behaviour, only when targets were added/removed)

| What changed | Where |
|---|---|
| Readiness probe: periodSeconds → 5, timeoutSeconds → 2 | payment, wallet · dev, staging, prod |
| Replicas | payment · staging 2 → 3, prod 3 → 4<br>wallet · staging 2 → 3 |
| PodDisruptionBudget added | payment, wallet · prod |
| ConfigMap content changed (new generated name) | wallet · dev, staging |

<details><summary>Full diffs by environment (6)</summary>
#### payment · dev
<details><summary>Modified · Deployment.apps / demo / payment-api</summary> diff </details>
…
</details>
```

When nothing changed: the heading, the "No semantic changes found in rendered resources." line, and nothing else, as today.

### "What changed" rows

Built in `report.py` from `report["changes"]`.

- **Grouping key.** Each Modified field row maps to `(kind, family)`:
  - For pod-template paths (the existing `CONTAINER_FIELD` pattern and `pod_container_path` kinds), strip the prefix up to and including `containers[<name>].` and take the first remaining segment as the family (`readinessProbe`, `resources`, `image`, `env`, …). Keep the container name in the row text only when the same resource has more than one container changed.
  - Otherwise the family is the first two path segments (`spec.replicas`, `spec.minReadySeconds`, `data.<key>`).
- **Row text.** A label for the family plus its leaf changes. A small label table covers common families (Replicas, Container image, Readiness probe, Liveness probe, Startup probe, CPU and memory, Environment variables, ConfigMap reference, Minimum ready time). Unlabelled families show the shortened path in `<code>`. Leaf changes render as `leaf before → after`, or `leaf → after` when added, or `leaf removed`.
- **Merging across targets.** Rows with the same `(kind, family, leaf changes)` merge, and "Where" lists the places. Rows with the same `(kind, family)` but different values also merge into one row, and "Where" shows each place with its own values (the Replicas example).
- **Added and removed resources** each get a row: `<Kind> added` / `<Kind> removed`, merged by kind across places. The ConfigMap pair already detected by `configmap_switches` collapses into one row, "ConfigMap content changed (new generated name)".
- **"Where" text.** Group places by app, then list that app's environments in report order. Apps with identical environment lists share one line (`payment, wallet · dev, staging, prod`). Do not write "all environments": the report does not carry the full inventory, so that claim could be false.
- **Order.** Rows with a risk entry first, then added/removed resources, then modified fields in path order.
- **Redacted fields.** A field whose values are `[redacted]` on both sides renders as `<field> changed (value hidden)`.

### Full diffs

One outer `<details>` holding a `####` heading per target and the existing per-resource `<details>` blocks. Inside each resource, show the diff only. Fall back to today's field table when a change has no hunks (large resources, legacy reports). Keep "Changed protected fields".

### Size handling

Same cap and order as today: if the full comment is too big, drop the full-diff section first, then the summary table, keeping header, alerts, and the limit note. Alerts are always kept, capped to 20 entries plus "+N more".

## Risk entries

Computed in the engine after field comparison, before scrubbing. Each entry is a fixed-shape list that `report.validate` checks:

`[category, target, group, kind, namespace, name, field, before, after]`

- `category`: one of `security`, `scale-down`, `removed`.
- `field`, `before`, `after`: display strings in the same format as field rows. Empty strings when not applicable.
- All string members pass through the existing `scrub` like other report text. The report stores them under a new top-level key `risks`, capped at 256 entries. `validate` requires the key and its shape.

### Rules

1. **Security, any environment.**
   - Resource kinds already treated as sensitive (Secret, RBAC Role/ClusterRole/RoleBinding/ClusterRoleBinding, NetworkPolicy), when Added, Removed, or Modified.
   - Admission webhooks: `admissionregistration.k8s.io` `ValidatingWebhookConfiguration` and `MutatingWebhookConfiguration`.
   - Any changed field whose path contains `securityContext`, or whose pod-spec path ends in `hostNetwork`, `hostPID`, `hostIPC`, `serviceAccountName`, `automountServiceAccountToken`, or is a `volumes[*].hostPath` subtree.
   - One entry per resource for kind-based matches. One entry per field for field-based matches.
2. **Scale-down, production targets only.**
   - `spec.replicas` decreases, or is removed from a resource that had it.
   - A container `resources.requests.*` or `resources.limits.*` value decreases, or is removed.
   - Comparison uses Kubernetes quantity parsing (decimal and binary suffixes, `m`, exponent form). If either side cannot be parsed, emit the entry anyway with the raw values: when in doubt, warn.
   - Increases never create an entry.
3. **Removed, any environment.**
   - Every Removed resource, except a ConfigMap that is the old half of a detected ConfigMap switch. That exception is computed in the engine with the same rule `configmap_switches` uses.
   - Every removed target from `report["targets"]`.

### Keeping the box quiet (Claude's calls, from the anti-goals)

- **Removed targets fold their resources.** When a whole target is removed, it produces one `removed` entry for the target. Its resources produce no separate entries, except kind-based `security` entries for Secrets, RBAC and webhooks, which are folded into a single `security` entry for that target ("removes 2 Secrets, 1 RoleBinding").
- **Secret switches.** A Secret removed and another added in the same target and namespace, where a workload reference changes from the old name to the new one (the same pairing rule as ConfigMaps, applied to `secretRef`/`secretKeyRef`/`secret` volume references), produce one `security` entry, "Secret content changed (new generated name)", and no `removed` entry.
- **One entry per resource, highest category wins.** Order: `security`, `scale-down`, `removed`. Field-based security entries are the exception, one per field.
- **Risks ignore the field budget.** They are computed from the raw objects of every compared resource, not only those that fit the 256-row and 100k-character budget, so padding a PR with noise cannot push a risk out of view. The alert box renders even when `truncated` is true. When more than 256 entries exist, security entries are kept first, then scale-down, then removed.
- **Environment relabelling.** A target counts as production if its environment is production in either the base or the head revision, so renaming `prod` to `prod2` in a PR doesn't escape the rule.
- **Entries carry `app` and `env`.** The entry shape becomes `[category, app, env, target, group, kind, namespace, name, field, before, after]`, because a removed target may have no change rows to look these up from.
- **The comment marker stays the same**, so existing comments update in place.

### Which targets are production

- Default: a target is production when its `environment` label, lowercased, is `prod` or `production`.
- New optional top-level config key `productionEnvironments`: a list of environment labels (validated with `label`). When present it replaces the defaults for that revision.
- Auto-discovered targets (no `.manifest-diff.yaml`) always have environment `default`. For these, a target is also production when any segment of its chart or kustomization path, lowercased, is `prod` or `production` (for example `apps/web/overlays/production`). Each revision evaluates its own targets, and the either-revision rule below applies.
- The effective set is the union of both revisions' sets (each revision contributes its list, or the defaults when it has none). A PR can therefore add production environments but never remove one that the base treats as production. This mirrors how `sensitivePaths` is unioned.

## Testing

- Engine: each risk rule on synthetic inputs, including the quantity edge cases (`500m` vs `0.5`, `1Gi` vs `1024Mi`, unparseable values), the ConfigMap-switch exception, and the production-set union (a head config with `productionEnvironments: []` must not remove `prod`).
- Report: layout snapshot for test-argocd PR #3-like input; merging identical rows; merging differing values; "Where" grouping; alert capping; size fallbacks; validation rejects malformed `risks`.
- Redaction: a short Secret literal appearing in a replica-less field never shows in the warning box or summary.
- Publisher: envelope version 2 accepted, version 1 rejected.
- End to end: render test-argocd PR #3 locally and confirm the new layout; update the README example section and sample text.

## Decided by the user

- Layout A.
- Risk means security changes, production replica or resource drops, and removed resources.
- Production is detected by environment name, with a config override.
- Approved the design on 2026-11-30.

## Calls made by Claude

- Approach 2 (risk in the engine).
- Union of base and head production sets, so a PR cannot hide its own warnings.
- Expanded security field list (host namespaces, hostPath, service account fields, webhooks).
- Warn on unparseable quantities.
- Explicit environment lists instead of "all environments".
- Envelope version bump to 2 with no compatibility path.
- Path-segment production detection for auto-discovered targets (raised by the builder check).
- The "Keeping the box quiet" rules (raised by the builder check).

## Left to the builder

- Exact label wording for families and the leaf-change formatting.
- Internal function boundaries in `report.py` and the engine.
- Quantity parser implementation details, within the rules above.
