"""Risk rules for review alerts. Uses only the standard library."""

import json
import re
from collections import Counter
from fractions import Fraction

PRODUCTION_DEFAULTS = frozenset({"prod", "production"})
CATEGORIES = ("security", "scale-down", "removed")
MAX_RISKS = 256
RBAC = "rbac.authorization.k8s.io"
SECURITY_KINDS = frozenset(
    {
        ("", "Secret"),
        (RBAC, "Role"),
        (RBAC, "ClusterRole"),
        (RBAC, "RoleBinding"),
        (RBAC, "ClusterRoleBinding"),
        ("networking.k8s.io", "NetworkPolicy"),
        ("admissionregistration.k8s.io", "ValidatingWebhookConfiguration"),
        ("admissionregistration.k8s.io", "MutatingWebhookConfiguration"),
    }
)
CONTAINER_FIELD = re.compile(
    r"spec\.(?:jobTemplate\.spec\.)?(?:template\.spec\.)?"
    r"(?:containers|initContainers)\[[^\]]+\]\.(.+)"
)
DEPLOYMENT_CONFIG_REF = re.compile(
    r"spec\.template\.spec\.(?:(?:containers|initContainers)\[[^\]]+\]\."
    r"(?:envFrom\[\d+\]\.(?:configMapRef|secretRef)"
    r"|env\[[^\]]+\]\.valueFrom\.(?:configMapKeyRef|secretKeyRef))\.name"
    r"|volumes\[[^\]]+\]\.(?:configMap\.name|secret\.secretName))"
)
QUANTITY = re.compile(
    r"([+-]?\d{1,30}(?:\.\d{1,30})?(?:[eE][+-]?\d{1,3})?)(Ki|Mi|Gi|Ti|Pi|Ei|n|u|m|k|M|G|T|P|E)?"
)
SUFFIXES = {
    "n": Fraction(1, 10**9),
    "u": Fraction(1, 10**6),
    "m": Fraction(1, 1000),
    "k": Fraction(10**3),
    "M": Fraction(10**6),
    "G": Fraction(10**9),
    "T": Fraction(10**12),
    "P": Fraction(10**15),
    "E": Fraction(10**18),
    **{s: Fraction(1024**i) for i, s in enumerate(("Ki", "Mi", "Gi", "Ti", "Pi", "Ei"), 1)},
}
HOST_FIELDS = ("hostNetwork", "hostPID", "hostIPC", "serviceAccountName")


def parse_quantity(text):
    match = QUANTITY.fullmatch(text.strip())
    if not match:
        return None
    return Fraction(match[1]) * SUFFIXES.get(match[2], 1)


def security_field(path):
    last = path.rsplit(".", 1)[-1]
    return (
        "securityContext" in path
        or last in (*HOST_FIELDS, "automountServiceAccountToken")
        or ".hostPath" in path
    )


def decode(text):
    try:
        return str(json.loads(text))
    except ValueError:
        return text


def scale_down(path, before, after):
    match = CONTAINER_FIELD.fullmatch(path)
    resource = match and match[1].startswith(("resources.requests.", "resources.limits."))
    if not (path == "spec.replicas" or resource):
        return False
    if before in ("∅", "[redacted]") or after == "[redacted]":
        return False
    if after == "∅":
        return True
    old, new = parse_quantity(decode(before)), parse_quantity(decode(after))
    if old is None or new is None:
        return before != after
    return new < old


def switches(changes):
    # Names in field rows are JSON strings. Pair only visible, same-namespace objects of one kind.
    objects = {}
    for key, status, _ in changes:
        group, kind, ns, name = key
        if (
            (group, kind) in (("", "ConfigMap"), ("", "Secret"))
            and ns
            and "[redacted]" not in (ns, name)
        ):
            objects[status, kind, ns, json.dumps(name, ensure_ascii=False)] = tuple(key)

    paired = {}
    for key, status, rows in changes:
        if (key[0], key[1], status) != ("apps", "Deployment", "Modified"):
            continue
        for path, before, after in rows:
            if before == after or not DEPLOYMENT_CONFIG_REF.fullmatch(path):
                continue
            for kind in ("ConfigMap", "Secret"):
                old = objects.get(("Removed", kind, key[2], before))
                new = objects.get(("Added", kind, key[2], after))
                if old and new:
                    paired[old] = new
    return paired


def assess(app, env, target, production, changes, target_removed):
    def entry(category, key=("", "", "", ""), field="", before="", after=""):
        return [category, app, env, target, *key, field, before, after]

    if target_removed:
        risks = [entry("removed")]
        counts = Counter(key[1] for key, _, _ in changes if key[:2] in SECURITY_KINDS)
        if counts:
            summary = ", ".join(f"{n} {kind}" for kind, n in sorted(counts.items()))
            risks.append(entry("security", after=summary))
        return risks

    paired = switches(changes)
    new_halves = set(paired.values())
    risks = []
    for key, status, rows in changes:
        key = tuple(key)
        if key[:2] in SECURITY_KINDS:
            if key not in paired:
                risks.append(entry("security", key, "switch" if key in new_halves else ""))
        elif status == "Removed":
            if key not in paired:
                risks.append(entry("removed", key))
        elif status == "Modified":
            for path, before, after in rows:
                if security_field(path):
                    risks.append(entry("security", key, path, before, after))
                if production and scale_down(path, before, after):
                    risks.append(entry("scale-down", key, path, before, after))
    return risks
