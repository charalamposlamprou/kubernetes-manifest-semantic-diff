"""The "What changed | Where" table. Uses only the standard library."""

import json
import re
from collections import Counter

from .markup import code, shown
from .risk import CONTAINER_FIELD, RESOURCE_FIELDS, Risk, switches

SEGMENT = re.compile(r"[^.\[]*(?:\[[^\]]*\])*")
POD_SPEC = re.compile(r"spec\.(?:jobTemplate\.spec\.)?template\.spec\.(.+)")
ENV_TIERS = (
    {"dev", "development", "test", "qa", "sandbox", "demo"},
    {"staging", "stage", "uat", "preprod", "pre-prod"},
    {"prod", "production"},
)
LABELS = {"spec.replicas": "Replicas", "spec.minReadySeconds": "Minimum ready time"}
CONTAINER_LABELS = {
    "image": "Container image",
    "readinessProbe": "Readiness probe",
    "livenessProbe": "Liveness probe",
    "startupProbe": "Startup probe",
    "resources": "CPU and memory",
    "env": "Environment variables",
    "envFrom": "Environment variables",
}
RESOURCE_LEAF = re.compile(r"(requests|limits)\.([A-Za-z0-9./-]+)")
RESOURCE_NAMES = {"cpu": "CPU", "memory": "memory"}
RESOURCE_ORDER = {"cpu": 0, "memory": 1}
# Row order: risky rows first, then added/removed resources (0), then fields by path (1).
RESOURCE_ROW, FIELD_ROW = 0, 1


def env_ranks(envs):
    # Natural environment order: dev-like, staging-like, prod-like, then unknown labels.
    def tier(env):
        return next((i for i, names in enumerate(ENV_TIERS) if env.lower() in names), 3)

    ordered = sorted(dict.fromkeys(envs), key=tier)
    return {env: i for i, env in enumerate(ordered)}


def describe(path):
    # Returns (family label, leaf, container name or None) for a field path.
    match = CONTAINER_FIELD.fullmatch(path)
    if match:
        rest = match[1]
        name = SEGMENT.match(rest)[0].split("[", 1)[0]
        container = path[: match.start(1) - 2].split("[", 1)[1]
        label = CONTAINER_LABELS.get(name) or code(name)
        return label, rest[len(name) :].lstrip("."), container
    pod = POD_SPEC.fullmatch(path)
    if pod:
        name = SEGMENT.match(pod[1])[0].split("[", 1)[0] or pod[1]
        return code(name), pod[1][len(name) :].lstrip("."), None
    family = SEGMENT.match(path)[0]
    if path[len(family) :].startswith("."):
        family += "." + SEGMENT.match(path[len(family) + 1 :])[0]
    family = family or path
    return LABELS.get(family) or code(family), path[len(family) :].lstrip("."), None


def with_unit(path, display):
    # Kubernetes "...Seconds" fields hold plain integers; show them as "5s".
    if path.endswith("Seconds") and re.fullmatch(r"-?[0-9]+", display):
        return json.dumps(display + "s")
    return display


def leaf_text(leaf, before, after):
    name = code(leaf) + " " if leaf else ""
    if before == after == "[redacted]":
        return name + "changed (value hidden)"
    if after == "∅":
        return name + "removed"
    if before == "∅":
        return f"{name}→ {shown(after)}"
    return f"{name}{shown(before)} → {shown(after)}"


def quantities(leaves):
    # "requests.cpu"/"limits.cpu" pairs as "CPU 10m → 25m (limit 100m → 200m)"; None otherwise.
    found = {}
    for leaf, before, after in leaves:
        match = RESOURCE_LEAF.fullmatch(leaf)
        if not match:
            return None
        found.setdefault(match[2], {})[match[1]] = leaf_text("", before, after)
    parts = []
    for name, sides in sorted(found.items(), key=lambda kv: RESOURCE_ORDER.get(kv[0], 2)):
        label = RESOURCE_NAMES.get(name) or code(name)
        if "requests" in sides:
            text = f"{label} {sides['requests']}"
            if "limits" in sides:
                text += f" (limit {sides['limits']})"
        else:
            text = f"{label} limit {sides['limits']}"
        parts.append(text)
    return ", ".join(parts)


def render(leaves):
    return quantities(leaves) or ", ".join(leaf_text(*leaf) for leaf in leaves)


def where_text(values, rank):
    # Group places by app, rank environments, and let apps with identical lines share one.
    # Values are raw leaf tuples, so lines merge on unclipped values and clip only at display.
    by_app = {}
    for (app, env), leaves in sorted(values.items(), key=lambda item: rank(*item[0])):
        by_app.setdefault(app, []).append((env, leaves))
    lines = {}
    for app, envs in by_app.items():
        lines.setdefault(tuple(envs), []).append(app)
    joiner = "; " if any(", " in render(leaves) for leaves in values.values()) else ", "
    return "<br>".join(
        ", ".join(map(code, apps))
        + " · "
        + joiner.join(code(env) + (" " + render(leaves) if leaves else "") for env, leaves in envs)
        for envs, apps in lines.items()
    )


class Flagged:
    """Which resources, and which of their fields, the warning box already names."""

    def __init__(self, risks):
        risks = [Risk(*entry) for entry in risks]
        self.entries = {
            ((r.target, r.group, r.kind, r.namespace, r.name), flagged_field(r)) for r in risks
        }
        self.resources = {ident for ident, _ in self.entries}

    def whole(self, ident):
        return (ident, None) in self.entries

    def field(self, ident, path):
        return (ident, path) in self.entries

    def anything(self, ident):
        return ident in self.resources


def flagged_field(risk):
    # None when the entry names the whole resource, otherwise the field path it names.
    return None if risk.field in RESOURCE_FIELDS else risk.field


class Row:
    """One table row: its label and, per (app, env) place, the field changes there."""

    def __init__(self, label, order):
        self.label, self.order, self.risky, self.places = label, order, False, {}

    def add(self, place, order, risky, leaf=None):
        self.order = min(self.order, order)
        self.risky |= risky
        leaves = self.places.setdefault(place, [])
        if leaf and leaf not in leaves:
            leaves.append(leaf)


def place_rank(changes, risks):
    # Apps in first-appearance order, environments in natural order.
    apps = list(dict.fromkeys([*(c["app"] for c in changes), *(Risk(*e).app for e in risks)]))
    envs = env_ranks([*(c["env"] for c in changes), *(Risk(*e).env for e in risks)])
    return lambda app, env: (apps.index(app), envs[env])


def collect_rows(changes, flagged):
    rows = {}

    def add(key, label, place, order, risky, leaf=None):
        rows.setdefault(key, Row(label, order)).add(place, order, risky, leaf)

    by_target = {}
    for change in changes:
        by_target.setdefault(change["target"], []).append(change)
    for target, items in by_target.items():
        paired, refs = switches([(c["resource"], c["status"], c["fields"]) for c in items])
        renamed = {*paired, *paired.values()}
        for change in items:
            resource = tuple(change["resource"])
            kind = resource[1]
            place = (change["app"], change["env"])
            ident = (target, *resource)
            status = change["status"]
            if status != "Modified":
                # A renamed ConfigMap/Secret shows as one switch row on its workload, and the
                # alert already names any added or removed resource it flags as a whole.
                if resource not in renamed and not flagged.whole(ident):
                    label = f"{code(kind)} {status.lower()}"
                    add(
                        ("status", kind, status),
                        label,
                        place,
                        (RESOURCE_ROW, ""),
                        flagged.anything(ident),
                    )
                continue
            containers = {describe(row[0])[2] for row in change["fields"]} - {None}
            for path, before, after in change["fields"]:
                risky = flagged.whole(ident) or flagged.field(ident, path)
                new = refs.get((resource, path))
                if new:
                    label = f"{new[1]} content changed (new generated name)"
                    risky = risky or flagged.anything((target, *new))
                    add(("switch", new[1]), label, place, (RESOURCE_ROW, ""), risky)
                    continue
                label, leaf, container = describe(path)
                if container and len(containers) > 1:
                    leaf = f"{container}.{leaf}" if leaf else container
                leaf = (leaf, with_unit(path, before), with_unit(path, after))
                add(("field", kind, label), label, place, (FIELD_ROW, path), risky, leaf)
    return rows


def row_text(key, row, rank, shared_labels):
    label = row.label
    if key[0] == "field" and shared_labels[label] > 1:
        label += f" ({code(key[1])})"
    values = {place: tuple(leaves) for place, leaves in row.places.items()}
    if len(set(values.values())) > 1:
        # Places changed differently: each place lists its own values.
        return label, where_text(values, rank)
    leaves = next(iter(values.values()))
    if leaves:
        label += (": " if any(leaf for leaf, _, _ in leaves) else " ") + render(leaves)
    return label, where_text(dict.fromkeys(values, ()), rank)


def summary_rows(changes, risks):
    rank = place_rank(changes, risks)
    rows = collect_rows(changes, Flagged(risks))
    # The same label for two kinds (e.g. "Replicas") gets the kind appended.
    shared_labels = Counter(key[2] for key in rows if key[0] == "field")
    ordered = sorted(rows.items(), key=lambda kv: (not kv[1].risky, kv[1].order))
    return [row_text(key, row, rank, shared_labels) for key, row in ordered]
