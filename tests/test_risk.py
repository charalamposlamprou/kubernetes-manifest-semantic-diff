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
    assert risks[0][8] == "switch"


def test_configmap_switch_has_no_removed_entry():
    old, new = ("", "ConfigMap", "demo", "c-aaa"), ("", "ConfigMap", "demo", "c-bbb")
    ref = "spec.template.spec.volumes[cfg].configMap.name"
    changes = [
        (old, "Removed", []),
        (new, "Added", []),
        (DEP, "Modified", [(ref, '"c-aaa"', '"c-bbb"')]),
    ]
    assert switches(changes) == {old: new}
    assert assess("app", "dev", "t", False, changes, False) == []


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
    risks = assess("a", "prod", "t", True, [(DEP, "Modified", rows)], False)
    assert [r[0] for r in risks] == ["scale-down"]
    secret = ("", "Secret", "demo", "x")
    assert [r[0] for r in assess("a", "dev", "t", False, [(secret, "Removed", [])], False)] == [
        "security"
    ]


def test_huge_exponent_is_unparseable_and_warns():
    assert parse_quantity("1e999999999") is None
    assert scale_down(f"{C}.resources.limits.cpu", '"4"', '"1e999999999"')


def test_oversized_mantissa_is_unparseable():
    assert parse_quantity("9" * 100000) is None
    assert scale_down(f"{C}.resources.limits.cpu", '"4"', '"' + "9" * 100000 + '"')
