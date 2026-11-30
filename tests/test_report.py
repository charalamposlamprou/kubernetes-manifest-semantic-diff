from manifest_diff.alerts import alert
from manifest_diff.markup import code
from manifest_diff.report import markdown
from manifest_diff.summary import summary_rows

PROBE = "spec.template.spec.containers[api].readinessProbe"
RBAC = "rbac.authorization.k8s.io"
REPLICAS = {"staging": ["2", "3"], "prod": ["3", "4"]}


def change(app, env, resource, status="Modified", fields=()):
    return {
        "target": f"{app}-{env}",
        "app": app,
        "env": env,
        "resource": resource,
        "status": status,
        "fields": [list(row) for row in fields],
    }


def build():
    # The test-argocd PR #3 shape, listed in dev, staging, prod order.
    changes = []
    for env in ("dev", "staging", "prod"):
        for app in ("payment", "wallet"):
            fields = [[f"{PROBE}.periodSeconds", "∅", "5"], [f"{PROBE}.timeoutSeconds", "∅", "2"]]
            if env in REPLICAS:
                fields.insert(0, ["spec.replicas", *REPLICAS[env]])
            if app == "wallet" and env == "dev":
                ref = "spec.template.spec.containers[api].envFrom[0].configMapRef.name"
                fields.append([ref, '"wallet-config-a"', '"wallet-config-b"'])
            dep = change(app, env, ["apps", "Deployment", env, f"{app}-api"], fields=fields)
            dep["hunks"] = ["@@ -1,1 +1,2 @@", " spec:", "+  readinessProbe: {}"]
            changes.append(dep)
            if app == "wallet" and env == "dev":
                for status, name in (("Removed", "wallet-config-a"), ("Added", "wallet-config-b")):
                    changes.append(change(app, env, ["", "ConfigMap", env, name], status))
            if env == "prod":
                pdb = ["policy", "PodDisruptionBudget", env, f"{app}-api"]
                changes.append(change(app, env, pdb, "Added"))
            if app == "payment" and env == "prod":
                secret = ["", "Secret", env, "payment-api-credentials"]
                changes.append(change(app, env, secret, "Added"))
    return changes


CHANGES = build()
RISKS = [
    [
        "security",
        "payment",
        "prod",
        "payment-prod",
        "",
        "Secret",
        "prod",
        "payment-api-credentials",
        "added",
        "",
        "",
    ]
]
REPORT = {
    "counts": {
        status: sum(c["status"] == status for c in CHANGES)
        for status in ("Added", "Modified", "Removed")
    },
    "targets": [],
    "changes": CHANGES,
    "errors": [],
    "truncated": False,
    "risks": RISKS,
    "risks_omitted": 0,
}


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


def test_risky_rows_come_first_then_added_and_removed():
    deploy = ["payment-prod", "apps", "Deployment", "prod", "payment-api"]
    scale = ["scale-down", "payment", "prod", *deploy, "spec.replicas", "3", "4"]
    labels = [r[0] for r in summary_rows(CHANGES, [*RISKS, scale])]
    assert labels[0].startswith("Replicas")
    assert labels.index("<code>PodDisruptionBudget</code> added") < labels.index(
        next(label for label in labels if label.startswith("Readiness probe"))
    )


def test_resources_named_in_the_alert_get_no_table_row():
    labels = [r[0] for r in summary_rows(CHANGES, RISKS)]
    assert "<code>Secret</code> added" not in labels
    other = change("wallet", "dev", ["", "Secret", "dev", "wallet-token"], "Added")
    rows = dict(summary_rows([*CHANGES, other], RISKS))
    assert rows["<code>Secret</code> added"] == "<code>wallet</code> · <code>dev</code>"


def test_layout_order_and_alert():
    body = markdown(REPORT, "9ba30f8" + "0" * 33)
    assert (
        body.index("[!WARNING]")
        < body.index("| What changed | Where |")
        < body.index("#### Full diffs")
        < body.index("<details><summary><code>payment</code> · <code>dev</code> · ")
    )
    assert "Secret" in body.split("| What changed")[0]


def test_header_counts():
    body = markdown(REPORT, "9ba30f8" + "0" * 33)
    total = len(CHANGES)
    assert (
        f"**{total} resources changed** · 2 apps · 3 environments · head <code>9ba30f8</code>"
        in body
    )
    assert (
        "<details><summary><code>wallet</code> · <code>dev</code> · 3 resources</summary>" in body
    )


def test_diff_heading_names_the_target_only_when_it_differs():
    renamed = [
        {**c, "target": "payment-demo"} if c["target"] == "payment-dev" else c for c in CHANGES
    ]
    body = markdown({**REPORT, "changes": renamed}, "9ba30f8" + "0" * 33)
    assert (
        "<details><summary><code>payment</code> · <code>dev</code> (target <code>payment-demo</code>) · "
        in body
    )
    assert "<details><summary><code>wallet</code> · <code>dev</code> · 3 resources" in body


def test_empty_report():
    empty = {**REPORT, "counts": dict.fromkeys(REPORT["counts"], 0), "changes": [], "risks": []}
    body = markdown(empty)
    assert "No semantic changes found in rendered resources." in body
    assert "[!WARNING]" not in body and "| What changed" not in body


def test_errors_render_a_caution_box():
    rep = {**REPORT, "errors": [["head", "wallet-prod", "kustomize: failed"]]}
    body = markdown(rep)
    assert (
        "> [!CAUTION]\n> Comparison incomplete. Failed targets are excluded from the counts.\n"
        f"> - <code>head</code> / <code>wallet-prod</code> — {code('kustomize: failed')}"
    ) in body


def test_alert_line_formats():
    entries = [
        ["security", "a", "prod", "t", "", "", "", "", "", "", "1 RoleBinding, 2 Secrets"],
        ["security", "a", "prod", "t", "", "Secret", "ns", "s2", "switch", "", ""],
        ["security", "a", "prod", "t", "", "Secret", "ns", "s3", "added", "", ""],
        ["security", "a", "dev", "t", RBAC, "ClusterRoleBinding", "", "crb", "removed", "", ""],
        ["security", "a", "dev", "t", RBAC, "Role", "ns", "r", "modified", "", ""],
        [
            "security",
            "a",
            "dev",
            "t",
            "apps",
            "Deployment",
            "ns",
            "api",
            "spec.template.spec.containers[api].securityContext.privileged",
            "false",
            "true",
        ],
        [
            "scale-down",
            "a",
            "prod",
            "t",
            "apps",
            "Deployment",
            "ns",
            "api",
            "spec.replicas",
            "4",
            "2",
        ],
        ["removed", "a", "staging", "t", "", "Service", "ns", "svc", "", "", ""],
        ["removed", "a", "staging", "old-target", "", "", "", "", "", "", ""],
    ]
    lines = alert(entries).split("\n")
    assert lines[:2] == ["> [!WARNING]", "> **Needs a careful look**"]
    a, prod, dev, staging = (f"<code>{x}</code>" for x in ("a", "prod", "dev", "staging"))
    assert lines[2:] == [
        f"> - Security: removes {code('1 RoleBinding, 2 Secrets')} · {a} · {prod}",
        f"> - Security: Secret content changed (new generated name) <code>s2</code> · {a} · {prod}",
        f"> - Security: new <code>Secret</code> <code>s3</code> · {a} · {prod}",
        f"> - Security: removed <code>ClusterRoleBinding</code> <code>crb</code> · {a} · {dev}",
        f"> - Security: changed <code>Role</code> <code>r</code> · {a} · {dev}",
        f"> - Security: <code>Deployment</code> <code>api</code> "
        f"<code>securityContext.privileged</code> <code>false</code> → <code>true</code> · {a} · {dev}",
        f"> - Scale down: <code>replicas</code> <code>4</code> → <code>2</code> · {a} · {prod}",
        f"> - Removed: <code>Service</code> <code>svc</code> · {a} · {staging}",
        f"> - Removed: target <code>old-target</code> · {a} · {staging}",
    ]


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


def test_oversized_report_drops_diffs_but_keeps_alert_and_table():
    big = [
        {**c, "fields": c["fields"] + [["data.x", "∅", '"' + "y" * 9000 + '"']]} for c in CHANGES
    ]
    body = markdown({**REPORT, "changes": big})
    assert len(body.encode()) <= 60_000 and "[!WARNING]" in body
    assert "| What changed | Where |" in body and "Full diffs" not in body
    assert "exceed the review limit" in body


def test_hostile_sizes_stay_under_the_limit_and_keep_alerts():
    huge = "\U0001f600" * 150_000
    risks = [["security", huge, huge, huge, "", huge, huge, huge, huge, huge, huge]] * 25
    rep = {**REPORT, "risks": risks, "errors": [["head", huge, huge]] * 256}
    rep["targets"] = [[huge, "Added"]] * 256
    body = markdown(rep, "f" * 40)
    assert len(body.encode()) <= 60_000
    assert "[!CAUTION]" in body and "[!WARNING]" in body and "+5 more" in body


def test_long_values_merge_unclipped_and_keep_their_tails():
    image = "spec.template.spec.containers[api].image"
    repo = '"123456789012.dkr.ecr.us-east-1.amazonaws.com/platform/payments-service-api:v1.2.'
    dev = change("payment", "dev", ["apps", "Deployment", "ns", "api"])
    dev["fields"] = [[image, repo + '3"', repo + '4"']]
    prod = change("payment", "prod", ["apps", "Deployment", "ns", "api"])
    prod["fields"] = [[image, repo + '1"', repo + '2"']]
    [(what, where)] = summary_rows([dev, prod], [])
    assert what == "Container image"
    dev_part, prod_part = where.split(", <code>prod</code>")
    assert "v1.2.3" in dev_part and dev_part.endswith("v1.2.4")
    assert "v1.2.1" in prod_part and prod_part.endswith("v1.2.2") and "&#8230;" in prod_part


def test_environments_follow_natural_order():
    changes = [
        change("a", env, ["apps", "Deployment", "ns", "api"], fields=[["spec.replicas", "1", "2"]])
        for env in ("production", "custom", "staging", "development")
    ]
    [(_, where)] = summary_rows(changes, [])
    names = ("development", "staging", "production", "custom")
    assert where == "<code>a</code> · " + ", ".join(f"<code>{e}</code>" for e in names)
    body = markdown(
        {
            **REPORT,
            "counts": {"Added": 0, "Modified": 4, "Removed": 0},
            "changes": changes,
            "risks": [],
        }
    )
    headings = [body.index(f"<summary><code>a</code> · <code>{e}</code> · ") for e in names]
    assert headings == sorted(headings)


def test_counts_line_omits_unknown_places():
    rep = {**REPORT, "truncated": True, "changes": [], "risks": []}
    body = markdown(rep)
    assert f"**{len(CHANGES)} resources changed**\n" in body and "0 apps" not in body


def test_hidden_values_are_not_shown():
    hidden = [["data.key", "[redacted]", "[redacted]"]]
    secret = change("a", "dev", ["", "Secret", "ns", "s"], fields=hidden)
    rows = summary_rows([secret], [])
    assert rows == [
        ("<code>data.key</code> changed (value hidden)", "<code>a</code> · <code>dev</code>")
    ]


def test_untrusted_text_is_encoded():
    bad = [["security", "<b>@x</b>", "dev", "t", "", "Secret", "ns", "|`x", "", "", ""]]
    assert "<b>" not in alert(bad) and "@x" not in alert(bad)
    hostile = change("<b>@x</b>", "dev|", ["apps", "Deployment", "ns", "d"])
    hostile["fields"] = [["spec.replicas", '"<img>@all|"', '"`x`\\n|"']]
    text = "".join("".join(row) for row in summary_rows([hostile], []))
    assert not any(s in text for s in ("<b>", "<img", "@", "|", "`", "\n"))


def test_alert_encodes_bidi_controls():
    bad = ["security", "a‮b", "dev", "t", "", "Secret", "ns", "x‮y", "added", "", ""]
    field = ["security", "a", "dev", "t", "apps", "Deployment", "ns", "d"]
    risky = [bad, [*field, "spec.template.spec.hostNetwork", "false", '"‮true"']]
    text = alert(risky)
    assert "‮" not in text and "&#8238;" not in text
    assert "&#92;u202e" in text


def test_more_line_counts_omitted_risks():
    many = [
        ["removed", "a", "dev", "t", "", "Service", "ns", f"s{i}", "", "", ""] for i in range(25)
    ]
    body = markdown({**REPORT, "risks": many, "risks_omitted": 10})
    assert "> - +15 more" in body
    only = markdown({**REPORT, "risks": [], "risks_omitted": 3})
    assert "[!WARNING]" in only and "> - +3 more" in only


def generated_switch(workload, kind, ref):
    lower = kind.lower()
    old = change("a", "prod", ["", kind, "ns", f"{lower}-aaa"], "Removed")
    new = change("a", "prod", ["", kind, "ns", f"{lower}-bbb"], "Added")
    fields = [[ref, f'"{lower}-aaa"', f'"{lower}-bbb"']]
    return [old, new, change("a", "prod", workload, fields=fields)]


def test_statefulset_configmap_switch_is_one_row():
    sts = ["apps", "StatefulSet", "ns", "db"]
    ref = "spec.template.spec.containers[db].envFrom[0].configMapRef.name"
    rows = summary_rows(generated_switch(sts, "ConfigMap", ref), [])
    assert [r[0] for r in rows] == ["ConfigMap content changed (new generated name)"]


def test_cronjob_secret_switch_is_one_row():
    cron = ["batch", "CronJob", "ns", "nightly"]
    ref = "spec.jobTemplate.spec.template.spec.volumes[creds].secret.secretName"
    changes = generated_switch(cron, "Secret", ref)
    risks = [
        ["security", "a", "prod", "a-prod", "", "Secret", "ns", "secret-bbb", "switch", "", ""]
    ]
    rows = summary_rows(changes, risks)
    assert [r[0] for r in rows] == ["Secret content changed (new generated name)"]
    body = markdown(
        {
            **REPORT,
            "counts": {"Added": 1, "Modified": 1, "Removed": 1},
            "changes": changes,
            "risks": risks,
        }
    )
    assert "Removed:" not in body


def test_each_environment_opens_with_one_click():
    body = markdown(REPORT, "9ba30f8" + "0" * 33)
    start = body.index(
        "<details><summary><code>payment</code> · <code>prod</code> · 3 resources</summary>"
    )
    section = body[start : body.index("</details>", start)]
    assert section.count("<details>") == 1 and "```diff" in section
    assert (
        "**Modified · <code>Deployment.apps</code> / <code>prod</code> / <code>payment-api</code>**"
        in section
    )


RES = "spec.template.spec.containers[api].resources"


def test_cpu_and_memory_read_as_request_with_limit():
    fields = [
        [f"{RES}.limits.cpu", '"100m"', '"200m"'],
        [f"{RES}.limits.memory", '"32Mi"', '"64Mi"'],
        [f"{RES}.requests.cpu", '"10m"', '"25m"'],
        [f"{RES}.requests.memory", '"16Mi"', '"32Mi"'],
    ]
    [(what, _)] = summary_rows(
        [change("a", "dev", ["apps", "Deployment", "ns", "api"], fields=fields)], []
    )
    assert (
        what
        == "CPU and memory: CPU 10m → 25m (limit 100m → 200m), memory 16Mi → 32Mi (limit 32Mi → 64Mi)"
    )


def test_cpu_limit_alone_names_the_limit():
    fields = [[f"{RES}.limits.cpu", '"100m"', '"200m"']]
    [(what, _)] = summary_rows(
        [change("a", "dev", ["apps", "Deployment", "ns", "api"], fields=fields)], []
    )
    assert what == "CPU and memory: CPU limit 100m → 200m"


ALL_CLEAR = "✅ No risky changes found."


def test_all_clear_line_only_when_nothing_is_risky():
    safe = {**REPORT, "risks": []}
    body = markdown(safe)
    assert body.index(ALL_CLEAR) < body.index("| What changed | Where |")
    assert ALL_CLEAR not in markdown(REPORT)
    assert ALL_CLEAR not in markdown({**safe, "errors": [["head", "t", "Renderer failed."]]})
    assert ALL_CLEAR not in markdown({**safe, "risks_omitted": 3})


def test_seconds_fields_show_their_unit():
    labels = [r[0] for r in summary_rows(CHANGES, RISKS)]
    probe = next(label for label in labels if label.startswith("Readiness probe"))
    assert (
        probe
        == "Readiness probe: <code>periodSeconds</code> → 5s, <code>timeoutSeconds</code> → 2s"
    )
    ready = [["spec.minReadySeconds", "∅", "5"], ["spec.replicas", "1", "2"]]
    rows = [
        r[0]
        for r in summary_rows(
            [change("a", "dev", ["apps", "Deployment", "ns", "x"], fields=ready)], []
        )
    ]
    assert "Minimum ready time → 5s" in rows and "Replicas 1 → 2" in rows
    hidden = [["spec.minReadySeconds", "[redacted]", "[redacted]"]]
    rows = summary_rows([change("a", "dev", ["apps", "Deployment", "ns", "x"], fields=hidden)], [])
    assert rows[0][0] == "Minimum ready time changed (value hidden)"
