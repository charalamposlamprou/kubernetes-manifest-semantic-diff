"""Risk rules for review alerts. Uses only the standard library."""

import json
import re
from collections import Counter, namedtuple
from fractions import Fraction

PRODUCTION_DEFAULTS = frozenset({"prod", "production"})
CATEGORIES = ("security", "scale-down", "removed")
MAX_RISKS = 256
# Field names for the 11 strings of a risk entry, as stored in the report.
Risk = namedtuple("Risk", "category app env target group kind namespace name field before after")
# Values of the field slot that describe the whole resource rather than a field path.
RESOURCE_FIELDS = ("", "switch", "added", "removed", "modified")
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
# A ConfigMap or Secret reference below a workload's pod spec. The group names the kind.
CONFIG_REF = re.compile(
    r"(?:containers|initContainers)\[[^\]]+\]\."
    r"(?:envFrom\[\d+\]\.(configMap|secret)Ref"
    r"|env\[[^\]]+\]\.valueFrom\.(configMap|secret)KeyRef)\.name"
    r"|volumes\[[^\]]+\]\.(?:(configMap)\.name|(secret)\.secretName)"
)
PRIVILEGED = re.compile(
    r"(?:containers|initContainers)\[[^\]]+\]\.securityContext\."
    r"(?:privileged|allowPrivilegeEscalation)"
)
HOST_PATH = re.compile(r"(volumes\[[^\]]+\]\.hostPath)(?:\.(.+))?")
STATUS_FIELDS = {"Added": "added", "Removed": "removed", "Modified": "modified"}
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


def pod_container_path(group, kind):
    if (group, kind) == ("", "Pod"):
        return ("spec",)
    if (group, kind) == ("batch", "CronJob"):
        return ("spec", "jobTemplate", "spec", "template", "spec")
    if (group == "apps" and kind in ("Deployment", "StatefulSet", "DaemonSet", "ReplicaSet")) or (
        group,
        kind,
    ) in {("batch", "Job"), ("", "ReplicationController")}:
        return ("spec", "template", "spec")
    return None


def pod_field(group, kind, path):
    # The part of a field path below the kind's pod spec, or None.
    pod = pod_container_path(group, kind)
    prefix = ".".join(pod) + "." if pod else None
    return path[len(prefix) :] if prefix and path.startswith(prefix) else None


def plural(n, word):
    if n == 1:
        return f"{n} {word}"
    if word.endswith("y") and word[-2:-1] not in tuple("aeiou"):
        return f"{n} {word[:-1]}ies"
    return f"{n} {word}s"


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
    # Returns {old half: new half} and {(workload, reference path): new half}.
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
    refs = {}
    for key, status, rows in changes:
        if status != "Modified":
            continue
        for path, before, after in rows:
            rest = pod_field(key[0], key[1], path)
            match = before != after and rest is not None and CONFIG_REF.fullmatch(rest)
            if not match:
                continue
            kind = "ConfigMap" if "configMap" in match.groups() else "Secret"
            old = objects.get(("Removed", kind, key[2], before))
            new = objects.get(("Added", kind, key[2], after))
            if old and new:
                paired[old] = new
                refs[tuple(key), path] = new
    return paired, refs


def added_settings(group, kind, rows):
    # Risky pod settings of a new workload, from its field rows: (path, value, row paths).
    found = {}
    for path, _, after in rows:
        rest = pod_field(group, kind, path)
        if rest is None:
            continue
        host = HOST_PATH.fullmatch(rest)
        if host and after != "null":
            field = path[: len(path) - len(rest)] + host[1]
            leaves, paths = found.setdefault(field, ({}, []))
            leaves[host[2]] = after
            paths.append(path)
        elif after == "true" and (
            PRIVILEGED.fullmatch(rest) or rest in ("hostNetwork", "hostPID", "hostIPC")
        ):
            found[path] = ({None: after}, [path])
    for field, (leaves, paths) in found.items():
        if None in leaves:
            value = leaves[None]
        else:
            value = json.dumps(
                {k: loads(v) for k, v in leaves.items()},
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            )
        yield field, value, paths


def loads(text):
    try:
        return json.loads(text)
    except ValueError:
        return text


def assess(app, env, target, production, changes, target_removed, hidden=None):
    # Rows carry unmasked values. hidden maps a resource key to the row paths whose values
    # are protected: the rules still read them, but the entry shows them as redacted.
    hidden = hidden or {}

    def entry(category, key=("", "", "", ""), field="", before="", after="", paths=None):
        if hidden.get(key, set()).intersection((field,) if paths is None else paths):
            before = after = "[redacted]"
        return [category, app, env, target, *key, field, before, after]

    if target_removed:
        risks = [entry("removed")]
        counts = Counter(key[1] for key, _, _ in changes if tuple(key[:2]) in SECURITY_KINDS)
        if counts:
            summary = ", ".join(plural(n, kind) for kind, n in sorted(counts.items()))
            risks.append(entry("security", after=summary))
        return risks

    paired, _ = switches(changes)
    new_halves = set(paired.values())
    risks = []
    for key, status, rows in changes:
        key = tuple(key)
        if key[:2] in SECURITY_KINDS:
            if key not in paired:
                field = "switch" if key in new_halves else STATUS_FIELDS[status]
                risks.append(entry("security", key, field, paths=()))
        elif status == "Removed":
            if key not in paired:
                risks.append(entry("removed", key))
        elif status == "Added":
            for field, value, paths in added_settings(key[0], key[1], rows):
                risks.append(entry("security", key, field, "∅", value, paths))
        else:
            for path, before, after in rows:
                if security_field(path):
                    risks.append(entry("security", key, path, before, after))
                if production and scale_down(path, before, after):
                    risks.append(entry("scale-down", key, path, before, after))
    return risks
