import json
import shutil

import pytest
import yaml

from manifest_diff.config import inventory
from manifest_diff.input import Problem
from manifest_diff.render import Renderer
from manifest_diff.report import markdown, validate
from manifest_diff.semantic import flatten


def edit(path, old, new):
    original = path.read_text()
    assert old in original
    path.write_text(original.replace(old, new))


def configure(root, targets):
    (root / ".manifest-diff.yaml").write_text(yaml.safe_dump({"version": 1, "targets": targets}))


@pytest.mark.parametrize("tool", ["helm", "kustomize", "mixed"])
def test_real_discovery(tmp_path, run, tool, pair):
    for root in pair:
        (root / ".manifest-diff.yaml").unlink()
        if tool != "mixed":
            shutil.rmtree(root / "examples" / ("backend" if tool == "helm" else "payments"))
    targets, _, _ = inventory(pair[0])
    assert len(targets) == {"helm": 1, "kustomize": 3, "mixed": 4}[tool]
    result = run(pair)
    assert not result["errors"] and "No semantic changes" in markdown(result)


def test_mixed_patch_and_values(pair, run):
    head = pair[1] / "examples"
    edit(head / "backend/overlays/production/capacity.yaml", "replicas: 3", "replicas: 4")
    edit(
        head / "backend/overlays/production/kustomization.yaml",
        'newTag: "1.0.0"',
        'newTag: "2.0.0"',
    )
    edit(head / "environments/production/payments.yaml", "100m", "250m")
    edit(head / "environments/production/payments.yaml", "256Mi", "512Mi")
    out = run(pair)
    assert not out["errors"] and out["counts"] == {"Added": 0, "Modified": 2, "Removed": 0}
    rows = {row[0]: row[1:] for change in out["changes"] for row in change["fields"]}
    assert rows["spec.replicas"] == ["3", "4"]
    assert rows["spec.template.spec.containers[backend].image"][1].endswith(':2.0.0"')
    assert rows["spec.template.spec.containers[payments].resources.requests.cpu"] == [
        '"100m"',
        '"250m"',
    ]
    assert rows["spec.template.spec.containers[payments].resources.limits.memory"] == [
        '"256Mi"',
        '"512Mi"',
    ]
    body = markdown(out)
    overview, details = body.split("<details>", 1)
    assert "**2 resources changed** · 2 apps · 2 environments" in overview
    assert "| What changed | Where |" in overview
    assert "Replicas 3 → 4 | <code>backend</code> · <code>production</code> |" in overview
    assert "Container image" in overview and "CPU and memory" in overview
    assert "Full diffs by environment (2)" in details
    assert "<details open>" not in body
    assert "--- a/rendered/backend-production/production/Deployment.apps/backend.yaml" in body
    assert "+++ b/rendered/payments-production/production/Deployment.apps/payments.yaml" in body
    assert "\n-  replicas: 3\n+  replicas: 4\n" in body
    assert "image: ghcr.io/example/backend:2.0.0" in body
    assert "cpu: 250m" in body and body.count("```diff") == 2 and "\n@@ -" in body


@pytest.mark.parametrize("action", ["add", "remove"])
def test_target_inventory(pair, run, action):
    configure(pair[0 if action == "add" else 1], [])
    out = run(pair)
    status = "Added" if action == "add" else "Removed"
    assert len(out["targets"]) == 6 and out["counts"][status] > 30 and not out["errors"]
    assert all(x[1] == status for x in out["targets"])
    assert ("--- /dev/null" if action == "add" else "+++ /dev/null") in markdown(out)


@pytest.mark.parametrize("tool", ["helm", "kustomize"])
def test_render_failure_is_not_deletion(pair, run, tool):
    for root in pair:
        configure(
            root,
            [
                {
                    "name": "sample",
                    "type": tool,
                    ("chart" if tool == "helm" else "path"): (
                        "examples/payments" if tool == "helm" else "examples/backend/base"
                    ),
                }
            ],
        )
    sentinel = "private" + "-fixture-error"
    if tool == "helm":
        (pair[1] / "examples/payments/templates/fail.yaml").write_text(
            '{{ fail "' + sentinel + '" }}'
        )
    else:
        (pair[1] / "examples/backend/base/workload.yaml").write_text(sentinel + ": [")
    out = run(pair)
    assert out["errors"][0][:2] == ["head", "sample"] and sum(out["counts"].values()) == 0
    safe = sentinel not in json.dumps(out) and "incomplete" in markdown(out)
    assert safe


def test_missing_values(pair, run):
    (pair[1] / "examples/environments/production/payments.yaml").unlink()
    out = run(pair)
    assert out["errors"] and not out["changes"]


def test_secret_and_policy_union(pair, run):
    old, new = "CANARY" + "-BEFORE", "CANARY" + "-AFTER"
    for root, token in zip(pair, [old, new], strict=True):
        cfg = root / ".manifest-diff.yaml"
        data = yaml.safe_load(cfg.read_text())
        data["targets"] = [t for t in data["targets"] if t["name"] == "payments-production"]
        data["sensitivePaths"] = ["/data/private"] if root == pair[0] else []
        cfg.write_text(yaml.safe_dump(data))
        with (root / "examples/environments/production/payments.yaml").open("a") as f:
            f.write(f"dummyToken: {token}\n")
        (root / "examples/payments/templates/config.yaml").write_text(
            "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: test}\ndata:\n  private: extra-"
            + token
            + "\n"
        )
    out = run(pair)
    assert out["counts"]["Modified"] == 2
    safe = all(v not in json.dumps(out) + markdown(out) for v in (old, new))
    assert safe
    assert all(r[1:] == ["[redacted]", "[redacted]"] for c in out["changes"] for r in c["fields"])
    assert "Changed protected fields" in markdown(out)


def test_chart_capabilities_crds_hook_and_dependency(pair):
    root = pair[0]
    chart = root / "examples/payments"
    (chart / "crds").mkdir()
    (chart / "crds/widget.yaml").write_text(
        "apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\nmetadata: {name: widgets.sample.test}"
    )
    (chart / "templates/cap.yaml").write_text(
        '{{ if .Capabilities.APIVersions.Has "sample.test/v1" }}\napiVersion: v1\nkind: ConfigMap\nmetadata: {name: capability}\ndata: {version: "{{ .Capabilities.KubeVersion.Version }}"}\n{{ end }}'
    )
    configure(
        root,
        [
            {
                "name": "sample",
                "type": "helm",
                "chart": "examples/payments",
                "apiVersions": ["sample.test/v1"],
                "kubeVersion": "1.31.2",
            }
        ],
    )
    docs = flatten(Renderer(False).render(root, inventory(root)[0]["sample"]))
    by_name = {x["metadata"]["name"]: x for x in docs}
    assert {"widgets.sample.test", "sample-audit", "sample-check", "capability"} <= by_name.keys()
    assert by_name["capability"]["data"]["version"] == "v1.31.2"


@pytest.mark.parametrize("name", ["kustomization.yaml", "kustomization.yml", "Kustomization"])
def test_filenames(tmp_path, name):
    (tmp_path / name).write_text("resources: []")
    assert list(inventory(tmp_path)[0]) == ["root"]


def test_overlapping_discovery_and_explicit_precedence(tmp_path):
    (tmp_path / "Chart.yaml").write_text("name: sample")
    (tmp_path / "Kustomization").write_text("resources: []")
    with pytest.raises(Problem, match="Overlapping"):
        inventory(tmp_path)
    configure(tmp_path, [])
    assert not inventory(tmp_path)[0]


@pytest.mark.parametrize(
    "value", ["../escape", "/tmp", "./missing", "https://example.test/x", "--post-renderer"]
)
def test_invalid_values_paths(pair, value):
    configure(
        pair[0], [{"name": "test", "type": "helm", "chart": "examples/payments", "values": [value]}]
    )
    with pytest.raises(Problem):
        inventory(pair[0])


def test_symlink_and_unknown_options(pair):
    root = pair[0]
    configure(
        root, [{"name": "x", "type": "helm", "chart": "examples/payments", "postRenderer": "bad"}]
    )
    with pytest.raises(Problem, match="Unsupported"):
        inventory(root)
    (root / "link").symlink_to(root.parent)
    with pytest.raises(Problem, match="Symbolic"):
        inventory(root)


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


def test_production_environments_validation(tmp_path):
    (tmp_path / ".manifest-diff.yaml").write_text(
        "version: 1\nproductionEnvironments: [bad name!]\ntargets: []\n"
    )
    with pytest.raises(Problem):
        inventory(tmp_path)
    (tmp_path / ".manifest-diff.yaml").write_text(
        "version: 1\nproductionEnvironments: []\ntargets: []\n"
    )
    assert inventory(tmp_path)[2] == frozenset()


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


def test_one_character_secret_keeps_categories(pair, run):
    for root in pair:
        values = root / "examples/payments/values.yaml"
        values.write_text(values.read_text().replace("fixture-payments-only", "e"))
    edit(pair[1] / "examples/environments/production/payments.yaml", "replicas: 3", "replicas: 1")
    out = run(pair)
    validate(out)
    assert any(r[0] == "scale-down" for r in out["risks"])


def test_long_risk_values_are_truncated(pair, run):
    edit(
        pair[1] / "examples/backend/base/workload.yaml",
        "            runAsNonRoot: true\n",
        "            runAsNonRoot: true\n            seLinuxOptions: {level: "
        + "x" * 300_000
        + "}\n",
    )
    out = run(pair)
    validate(out)
    long = [r for r in out["risks"] if r[0] == "security" and r[2] == "production"]
    assert long and all(len(v) <= 201 for r in long for v in r[8:])
    assert any(v.endswith("…") for r in long for v in r[8:])
