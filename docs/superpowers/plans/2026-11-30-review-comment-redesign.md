# Risk-first Review Comment Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace the per-environment review comment with a risk-first layout that lists each distinct change once, backed by engine-computed risk entries.

**Architecture:** A new standard-library module `manifest_diff/risk.py` holds pure risk rules (quantities, security paths, switch pairing, entry assembly). `config.inventory` also returns each revision's production environment set. `engine.compare` calls `risk.assess` per target on the unbudgeted field rows, scrubs and caps the entries, and stores them as `report["risks"]`. `report.py` validates `risks` and renders the new layout. The artifact envelope moves to version 2.

**Tech Stack:** Python 3.12, PyYAML (engine only), pytest, ruff. Helm 4.1.1 and Kustomize 5.8.1 for integration tests.

**Spec:** `docs/superpowers/specs/2026-11-30-review-comment-redesign-design.md`

## Global Constraints

- `report.py`, `publish.py` and the new `risk.py` import only the standard library.
- The comment stays below 60,000 UTF-8 bytes, and the existing `MARKER` is unchanged.
- Every untrusted string rendered in Markdown goes through `code()` or `literal()`, as today.
- Every risk string passes through the engine's `scrub` before it leaves `compare`.
- Envelope `version` is `2`. The publisher rejects any other value.
- Risk entry shape: `[category, app, env, target, group, kind, namespace, name, field, before, after]`. All are strings, and `category` is one of `security`, `scale-down`, `removed`.
- At most 256 risk entries in the report (kept in order: security, scale-down, removed). At most 20 shown in the alert, plus `+N more`.
- Production defaults: environment label lowercased in `{"prod", "production"}`.
- Run `ruff check . && ruff format --check . && pytest` before every commit.

## Review Focus

1. **A PR that edits `productionEnvironments` in its head config.** It must never remove a production environment that the base treats as production. Test in Task 2 and Task 3.
2. **A Secret value that equals a replica count or quantity, such as `"3"`.** The alert box and summary must show `[redacted]`, never the literal. Test in Task 3.
3. **A truncated report (field budget exhausted).** The alert box still renders all risks, and the summary is built from the changes that are present. Test in Task 4.
4. **Resources removed by deleting an entire target.** This produces one `removed` entry, not one per resource. Test in Task 3.
5. **Quantities written in different units across revisions** (`0.5` → `500m`, `1Gi` → `1024Mi`). These are not scale-downs. Test in Task 1.

---

### Task 1: Risk rules module

**Files:**
- Create: `manifest_diff/risk.py`
- Test: `tests/test_risk.py`

**Interfaces:**
- Produces:
  - `PRODUCTION_DEFAULTS: frozenset[str] = frozenset({"prod", "production"})`
  - `CATEGORIES = ("security", "scale-down", "removed")`, `MAX_RISKS = 256`
  - `SECURITY_KINDS: frozenset[tuple[str, str]]`: `("", "Secret")`, `rbac.authorization.k8s.io` Role/ClusterRole/RoleBinding/ClusterRoleBinding, `("networking.k8s.io", "NetworkPolicy")`, `admissionregistration.k8s.io` ValidatingWebhookConfiguration/MutatingWebhookConfiguration.
  - `parse_quantity(text: str) -> fractions.Fraction | None`
  - `security_field(path: str) -> bool`, where `path` is the display path from `semantic.fields`, such as `spec.template.spec.containers[api].securityContext.runAsUser`
  - `scale_down(path: str, before: str, after: str) -> bool`, where `before`/`after` are display strings (`"3"`, `'"100m"'`, `"∅"`, `"[redacted]"`)
  - `switches(changes: list[tuple[tuple, str, list]]) -> dict[tuple, tuple]`: maps an old ConfigMap/Secret resource key to its replacement key
  - `assess(app: str, env: str, target: str, production: bool, changes: list[tuple[tuple, str, list]], target_removed: bool) -> list[list[str]]`

  Here `changes` items are `(resource_key, status, rows)`. `resource_key` is `(group, kind, namespace, name)` and `rows` is every `(path, before, after)` tuple from `semantic.fields` (empty for Added/Removed).

- [ ] **Step 1: Write failing tests in `tests/test_risk.py`**

```python
from fractions import Fraction
from manifest_diff.risk import assess, parse_quantity, scale_down, security_field, switches


def test_quantities():
    assert parse_quantity("500m") == parse_quantity("0.5") == Fraction(1, 2)
    assert parse_quantity("1Gi") == parse_quantity("1024Mi")
    assert parse_quantity("1e3") == parse_quantity("1k") == 1000
    assert parse_quantity("lots") is None and parse_quantity("") is None


C = "spec.template.spec.containers[api]"


def test_scale_down():
    assert scale_down("spec.replicas", "4", "2")
    assert scale_down("spec.replicas", "3", "∅")
    assert not scale_down("spec.replicas", "2", "3")
    assert scale_down(f"{C}.resources.limits.cpu", '"500m"', '"0.25"')
    assert not scale_down(f"{C}.resources.limits.cpu", '"0.5"', '"500m"')
    assert scale_down(f"{C}.resources.requests.memory", '"1Gi"', "∅")
    assert scale_down(f"{C}.resources.requests.cpu", '"1"', '"lots"')  # unparseable warns
    assert not scale_down(f"{C}.resources.requests.cpu", "∅", '"1"')
    assert not scale_down(f"{C}.image", '"a:2"', '"a:1"')


def test_security_fields():
    for leaf in (
        "securityContext.runAsUser",
        "hostNetwork",
        "hostPID",
        "hostIPC",
        "serviceAccountName",
        "automountServiceAccountToken",
        "volumes[data].hostPath.path",
    ):
        path = f"{C}.{leaf}" if leaf.startswith("security") else f"spec.template.spec.{leaf}"
        assert security_field(path), path
    assert not security_field(f"{C}.image")


DEP = ("apps", "Deployment", "demo", "web")


def test_secret_switch_is_one_security_entry():
    old, new = ("", "Secret", "demo", "s-aaa"), ("", "Secret", "demo", "s-bbb")
    ref = f"{C}.envFrom[0].secretRef.name"
    changes = [
        (old, "Removed", []),
        (new, "Added", []),
        (DEP, "Modified", [(ref, '"s-aaa"', '"s-bbb"')]),
    ]
    assert switches(changes) == {old: new}
    risks = assess("app", "prod", "t", True, changes, False)
    assert [r[0] for r in risks] == ["security"] and risks[0][7] == "s-bbb"


def test_removed_target_folds_resources():
    changes = [
        (("", "Service", "demo", "web"), "Removed", []),
        (DEP, "Removed", []),
        (("", "Secret", "demo", "a"), "Removed", []),
        (("", "Secret", "demo", "b"), "Removed", []),
    ]
    risks = assess("app", "prod", "t", True, changes, True)
    assert sorted(r[0] for r in risks) == ["removed", "security"]
    sec = next(r for r in risks if r[0] == "security")
    assert sec[5] == "" and sec[10] == "2 Secret"


def test_scale_down_only_in_production_and_highest_category():
    rows = [("spec.replicas", "4", "2")]
    assert assess("a", "staging", "t", False, [(DEP, "Modified", rows)], False) == []
    assert [r[0] for r in assess("a", "prod", "t", True, [(DEP, "Modified", rows)], False)] == [
        "scale-down"
    ]
    secret = ("", "Secret", "demo", "x")
    assert [r[0] for r in assess("a", "dev", "t", False, [(secret, "Removed", [])], False)] == [
        "security"
    ]
```

- [ ] **Step 2: Run `pytest tests/test_risk.py -v`.** Expected: FAIL with `ModuleNotFoundError: manifest_diff.risk`.

- [ ] **Step 3: Implement `manifest_diff/risk.py`.**

  - **Quantities:** parse with a regex `([+-]?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)(Ki|Mi|Gi|Ti|Pi|Ei|n|u|m|k|M|G|T|P|E)?` and `Fraction`.
  - **Shared regexes:** move `CONTAINER_FIELD` and `DEPLOYMENT_CONFIG_REF` from `report.py` into `risk.py`, and import them in `report.py`. `risk.py` never imports `report.py`, which avoids a circular import.
  - **`scale_down`:**
    - It applies to `spec.replicas` and any path matching `CONTAINER_FIELD` whose remainder starts with `resources.requests.` or `resources.limits.`.
    - Decode display strings with `json.loads`, except `"∅"` (absent) and `"[redacted]"` (never a scale-down).
    - It returns True when the value is removed, decreases, or either side can't be parsed while the values differ.
  - **`security_field`:**
    - True when `"securityContext"` is in the path.
    - True when the last segment is `hostNetwork`, `hostPID`, `hostIPC`, `serviceAccountName` or `automountServiceAccountToken`.
    - True when the path contains `.hostPath`.
  - **`switches`:**
    - Use the `DEPLOYMENT_CONFIG_REF` pairing logic.
    - Extend the regex with `envFrom[i].secretRef`, `env[x].valueFrom.secretKeyRef` and `volumes[x].secret.secretName` references.
    - A pair needs the same namespace, the old resource Removed, the new resource Added and the same kind (ConfigMap with ConfigMap, Secret with Secret).
  - **`assess` rules, in this order:**
    1. If `target_removed`:
       - Emit one `removed` entry with `group/kind/namespace/name/field/before/after` empty.
       - If any removed resource is in `SECURITY_KINDS`, emit one `security` entry with `kind=""`. Its `after` is the kind counts sorted by kind, joined `", "` (for example `"1 RoleBinding, 2 Secret"`).
       - Return.
    2. For each change, a kind in `SECURITY_KINDS` gives one `security` entry for that resource and nothing else. The old half of a Secret switch gives none, and the new half's entry uses `field="switch"`.
    3. Otherwise, a Removed resource gives one `removed` entry, unless it is the old half of a switch.
    4. Otherwise, for Modified resources, each row with `security_field` gives a `security` entry with the row's path, before and after. When `production` is set, each row with `scale_down` gives a `scale-down` entry.

- [ ] **Step 4: Run `pytest tests/test_risk.py -v`.** Expected: PASS. Then run the full gates.

- [ ] **Step 5: Commit** `git add manifest_diff/risk.py manifest_diff/report.py tests/test_risk.py && git commit -m "Add risk rules for review alerts"`

---

### Task 2: Production environments in config

**Files:**
- Modify: `manifest_diff/config.py` (`Target`, `inventory`)
- Modify: `tests/test_integration.py:30`, `tests/test_coverage_matrix.py:72,97,108` (unpack three values)
- Test: `tests/test_integration.py`

**Interfaces:**
- Produces:
  - `Target.discovered: bool = False`, a new last field. It is True for targets that came from `discover()`.
  - `inventory(root) -> tuple[dict[str, Target], tuple[str, ...], frozenset[str]]`. The third item is the lowercased production environment labels: the config's `productionEnvironments` when present, else `risk.PRODUCTION_DEFAULTS`.

- [ ] **Step 1: Write failing tests**

```python
def test_production_environments_key(tmp_path):
    root = tmp_path
    (root / "app").mkdir()
    (root / "app/kustomization.yaml").write_text("resources: []\n")
    (root / ".manifest-diff.yaml").write_text(
        "version: 1\nproductionEnvironments: [Live]\ntargets:\n"
        "  - {name: a, type: kustomize, path: app, environment: Live}\n"
    )
    targets, _, prod = inventory(root)
    assert prod == frozenset({"live"}) and not targets["a"].discovered


def test_discovered_targets_use_defaults(pair):
    for root in pair:
        (root / ".manifest-diff.yaml").unlink()
    targets, _, prod = inventory(pair[0])
    assert prod == frozenset({"prod", "production"})
    assert all(t.discovered for t in targets.values())
```

  Also add a case where `productionEnvironments: [bad name!]` raises `Problem` (it is validated with `label`).

- [ ] **Step 2: Run `pytest tests/test_integration.py -k "production or discovered" -v`.** Expected: FAIL (`ValueError: not enough values to unpack` or the config key is rejected).

- [ ] **Step 3: Implement.**
  - Add `"productionEnvironments"` to the allowed config keys.
  - Validate it with `strings` and then `label` on each item, and return the items lowercased.
  - Set `discovered=True` for items built from `discover()`.
  - Update `engine.compare`'s unpacking to `targets, policy, production = inventory(root)`, keeping the per-side sets for Task 3.
  - Update the three test unpackings.

- [ ] **Step 4: Run the full gates.** Expected: all pass.

- [ ] **Step 5: Commit** `git commit -am "Read production environments from config"`

---

### Task 3: Engine risk entries, report key and envelope v2

**Files:**
- Modify: `manifest_diff/engine.py` (`compare`)
- Modify: `manifest_diff/report.py` (`validate` only)
- Modify: `manifest_diff/cli.py:29`, `manifest_diff/publish.py:68-73` (version 2)
- Modify: fixtures in `tests/test_publish.py:13-19,38,137`, `tests/test_coverage_matrix.py:745-756`, `tests/test_boundaries.py:23` (add `"risks": []` and use version 2)
- Test: `tests/test_integration.py`, `tests/test_publish.py`

**Interfaces:**
- Consumes: `risk.assess`, `risk.CATEGORIES`, `risk.MAX_RISKS`, `risk.PRODUCTION_DEFAULTS`, and the `inventory` third item.
- Produces: `report["risks"]: list[list[str]]`, validated by `report.validate`, which requires 11 strings per entry, a valid category and at most 256 entries.

- [ ] **Step 1: Write failing tests**

```python
def test_prod_scale_down_and_removed_resources_raise_risks(pair, run):
    edit(
        pair[1] / "examples/backend/overlays/production/capacity.yaml", "replicas: 3", "replicas: 1"
    )
    rbac = pair[1] / "examples/backend/components/access/rbac.yaml"
    rbac.write_text(rbac.read_text().replace("verbs: [get]", "verbs: [get, list]"))
    out = run(pair)
    cats = {(r[0], r[2]) for r in out["risks"]}
    assert ("scale-down", "production") in cats and ("security", "production") in cats
    assert not any(r[0] == "scale-down" and r[2] != "production" for r in out["risks"])


def test_head_cannot_remove_production(pair, run):
    cfg = pair[1] / ".manifest-diff.yaml"
    cfg.write_text(
        cfg.read_text().replace("version: 1\n", "version: 1\nproductionEnvironments: []\n")
    )
    edit(
        pair[1] / "examples/backend/overlays/production/capacity.yaml", "replicas: 3", "replicas: 1"
    )
    assert any(r[0] == "scale-down" for r in run(pair)["risks"])


def test_removed_target_is_one_entry(pair, run):
    configure(
        pair[1],
        [
            t
            for t in yaml.safe_load((pair[1] / ".manifest-diff.yaml").read_text())["targets"]
            if t["name"] != "backend-staging"
        ],
    )
    removed = [r for r in run(pair)["risks"] if r[0] == "removed"]
    assert len(removed) == 1 and removed[0][3] == "backend-staging" and removed[0][5] == ""


def test_secret_literal_never_in_risks(pair, run):
    for root in pair:
        values = root / "examples/payments/values.yaml"
        values.write_text(values.read_text().replace("fixture-payments-only", "1"))
    edit(pair[1] / "examples/environments/production/payments.yaml", "replicas: 3", "replicas: 1")
    out = run(pair)
    entry = next(r for r in out["risks"] if r[0] == "scale-down")
    assert entry[10] == "[redacted]"
```

  In `tests/test_publish.py`, add a case where envelope version `1` is rejected by `unpack`, and a case where `validate` rejects a `risks` entry with 10 items or category `"other"`.

- [ ] **Step 2: Run them.** Expected: FAIL with `KeyError: 'risks'`.

- [ ] **Step 3: Implement in `compare`.**
  - **Production set:** the effective set is `base_set | head_set`. A target is production when its `env.lower()` is in the effective set in either revision. For a discovered target, it is also production when any `path.relative_to(root)` segment, lowercased, is in `risk.PRODUCTION_DEFAULTS`, again in either revision.
  - **Per target:** collect `(key, status, all_rows)`, where `all_rows = list(fields(...))` is computed before the existing budgeted row loop, and that loop consumes the list. Call `risk.assess(target.app, target.env, name, production, items, name not in right)`.
  - **Failed targets:** a target with a render error contributes no risks.
  - **After the loop:**
    - Sort by `CATEGORIES.index(entry[0])`, a stable sort.
    - Cap at `MAX_RISKS`. When capped, set `truncated = True`.
    - Run each entry through `scrub`.
    - Store the result as `report["risks"]`. Initialise `"risks": []` in the report dict so early-return error reports carry it.
  - **Envelope:** set `version` to 2 in `cli.py` and `publish.unpack`.

- [ ] **Step 4: Run the full gates.** Expected: all pass. The existing markdown tests still pass because the layout hasn't changed yet.

- [ ] **Step 5: Commit** `git commit -am "Compute review risks in the engine and carry them in envelope v2"`

---

### Task 4: Risk-first comment layout

**Files:**
- Modify: `manifest_diff/report.py` (replace `review_highlights`, `field_highlight` and `markdown`, and keep `resource_detail`, `resource_patch`, `code`, `literal` and `configmap_switches`)
- Modify: `tests/test_patch.py:85-108`, `tests/test_integration.py:58-64` (new expectations)
- Test: `tests/test_report.py` (new)

**Interfaces:**
- Consumes: `report["risks"]` from Task 3, and `risk.CONTAINER_FIELD`.
- Produces:
  - `summary_rows(changes: list[dict], risks: list[list[str]]) -> list[tuple[str, str]]`, giving `(what_html, where_html)` pairs
  - `alert(risks: list[list[str]]) -> str`
  - `markdown(report: dict, head: str | None = None) -> str`

**Exact copy fixed by the spec:**
- Header: `### Kubernetes manifest review`
- Counts line: `**{n} resource{s} changed** · {a} app{s} · {e} environment{s}`, followed by ` · head <code>{head[:7]}</code>` when `head` is given. `e` counts distinct `(app, env)` pairs in the changes and risks.
- Errors: a `> [!CAUTION]` block starting with `> Comparison incomplete. Failed targets are excluded from the counts.`, then one `> - side / name — message` line each, encoded with `code()`.
- Risks: a `> [!WARNING]` block starting with `> **Needs a careful look**`, then up to 20 lines, then `> - +N more` when there are more. Line formats, with every value encoded with `code()`:
  - `Security: <kind> <name> · <app> · <env>`. A field entry appends `<field> <before> → <after>`. A folded target entry reads `Security: removes <after> · <app> · <env>`. A switch reads `Security: Secret content changed (new generated name) <name> · …`.
  - `Scale down: <short field> <before> → <after> · <app> · <env>`
  - `Removed: <kind> <name> · <app> · <env>`. A removed target reads `Removed: target <target> · <app> · <env>`.
- Target inventory: the existing `**Target inventory**` list, unchanged, placed after the alerts and before the table.
- A field redacted on both sides renders as `<code>field</code> changed (value hidden)`.
- Table header: `| What changed | Where |`
- Full diffs: `<details><summary>Full diffs by environment ({k})</summary>`, then for each target `#### <app> · <env> · <target>` and its existing `resource_detail` blocks, ending with `</details>`.
- Empty report: the header, then `No semantic changes found in rendered resources.`, then the head line.
- Limit note: unchanged text.

- [ ] **Step 1: Write failing tests in `tests/test_report.py`** using a synthetic report built from the test-argocd PR #3 shape: payment and wallet targets × dev/staging/prod, readiness-probe rows in all six, replicas 2→3 and 3→4, PDB Added in prod, a ConfigMap switch in wallet dev, and one Secret Added risk.

```python
def test_identical_changes_collapse_into_one_row():
    rows = summary_rows(CHANGES, RISKS)
    probe = [r for r in rows if "Readiness probe" in r[0]]
    assert len(probe) == 1
    assert (
        probe[0][1]
        == "<code>payment</code>, <code>wallet</code> · <code>dev</code>, <code>staging</code>, <code>prod</code>"
    )


def test_differing_values_list_each_place():
    replicas = next(r for r in summary_rows(CHANGES, RISKS) if r[0].startswith("Replicas"))
    assert "<code>staging</code> 2 → 3" in replicas[1] and "<code>prod</code> 3 → 4" in replicas[1]


def test_configmap_switch_is_one_row():
    assert sum("ConfigMap" in r[0] for r in summary_rows(CHANGES, RISKS)) == 1


def test_layout_order_and_alert():
    body = markdown(REPORT, "9ba30f8" + "0" * 33)
    assert (
        body.index("[!WARNING]")
        < body.index("| What changed | Where |")
        < body.index("Full diffs by environment (6)")
    )
    assert "Secret" in body.split("| What changed")[0]


def test_alert_caps_at_twenty():
    many = [
        ["removed", "a", "dev", "t", "", "Service", "ns", f"s{i}", "", "", ""] for i in range(25)
    ]
    text = alert(many)
    assert text.count("\n> - ") == 21 and "+5 more" in text


def test_truncated_report_keeps_alert():
    rep = {**REPORT, "truncated": True, "changes": []}
    body = markdown(rep)
    assert "[!WARNING]" in body and "exceed the review limit" in body


def test_untrusted_text_is_encoded():
    bad = [["security", "<b>@x</b>", "dev", "t", "", "Secret", "ns", "|`x", "", "", ""]]
    assert "<b>" not in alert(bad) and "@x" not in alert(bad)
```

  Rewrite the `review_highlights` tests in `tests/test_patch.py:85-108` to call `summary_rows`, keeping their three scenarios: a switch collapses, an unrelated added ConfigMap stays a row, and a mismatched pair doesn't collapse. Update `tests/test_integration.py:58-64` to assert on `| What changed | Where |`, `Replicas` and the diff text.

- [ ] **Step 2: Run `pytest tests/test_report.py tests/test_patch.py -v`.** Expected: FAIL (`ImportError: summary_rows`).

- [ ] **Step 3: Implement.** Follow the spec's grouping rules ("What changed rows"):
  - **Family:** for container paths it is the first segment after `containers[<name>].`. Otherwise it is the first two path segments.
  - **Family labels:**
    - Replicas: `spec.replicas`
    - Container image: `image`
    - Readiness probe: `readinessProbe`
    - Liveness probe: `livenessProbe`
    - Startup probe: `startupProbe`
    - CPU and memory: `resources`
    - Environment variables: `env`, `envFrom`
    - Minimum ready time: `spec.minReadySeconds`
  - **Leaf text:** `leaf before → after`, `leaf → after` or `leaf removed`, with values shown via `literal()` after `json.loads` of the display string where possible.
  - **Row merging:**
    - Rows merge on `(kind, family, leaf text)` and record places.
    - Rows sharing `(kind, family)` with different leaf text merge into one row whose "Where" lists each place followed by its leaf values.
  - **Added/removed resources:** they give rows `<Kind> added` / `<Kind> removed` merged by kind. The ConfigMap pairs from `configmap_switches` become one `ConfigMap content changed (new generated name)` row.
  - **Ordering:**
    - Rows touching a resource or field named in `risks` come first.
    - Then added/removed rows.
    - Then the remaining rows in path order.
  - **Size fallback:** full → without the full-diffs section → header, alerts and limit note. Alerts are never dropped.
  - **Cleanup:** remove `review_highlights` and `field_highlight`.

- [ ] **Step 4: Run the full gates.** Expected: all pass.

- [ ] **Step 5: Commit** `git commit -am "Render the risk-first review comment"`

---

### Task 5: Documentation and end-to-end check

**Files:**
- Modify: `README.md` (intro sentence, "How a review works", "Configure the deployment inventory" table, "Example review" section, "Main CI" wording on line 228)

- [ ] **Step 1: Regenerate the example.** Apply `examples/review.patch` to an exported tree, run `python -m manifest_diff.cli --native BASE HEAD`, and paste the output in place of the "Example review" section. Run it again and confirm a byte-for-byte match, apart from the marker line.
- [ ] **Step 2: Document the config key.** Add a `productionEnvironments` row to the options table: "Environment labels treated as production for scale-down warnings. Defaults to `prod` and `production`. Either revision can add labels; neither can remove the other's." Add a short "What triggers a warning" list with the three rules. Change "Main CI" to "CI".
- [ ] **Step 3: Run end to end on test-argocd PR #3.**
  - Export base `7da12c5` and head `9ba30f8` with `git archive`, then run `--native`.
  - Expected: one Readiness probe row covering both apps and all three environments, a warning box with the payment-prod Secret, and a full-diffs section with 6 environments.
  - Also expected: `fictitious-payment-key` absent from the output, and the output under 60,000 bytes.
- [ ] **Step 4: Run the full gates and `actionlint`.** Expected: all pass.
- [ ] **Step 5: Commit** `git commit -am "Document risk-first review comments"`
