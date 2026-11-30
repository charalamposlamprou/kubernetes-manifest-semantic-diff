"""Strict report protocol and Markdown presentation. Uses only the standard library."""

import json
import re
from collections import Counter
from difflib import unified_diff
from urllib.parse import quote

from .risk import CATEGORIES, CONTAINER_FIELD, MAX_RISKS, plural, switches

MARKER = "<!-- kubernetes-manifest-semantic-diff:v1 -->"
STATUSES = ("Added", "Modified", "Removed")
HUNK_HEADER = re.compile(r"@@ -[0-9]+(?:,[0-9]+)? \+[0-9]+(?:,[0-9]+)? @@")
MAX_ALERTS = 20
SEGMENT = re.compile(r"[^.\[]*(?:\[[^\]]*\])*")
POD_SPEC = re.compile(r"spec\.(?:jobTemplate\.spec\.)?template\.spec\.(.+)")
SHORT_PREFIX = re.compile(r"(?:spec\.(?:jobTemplate\.spec\.)?template\.)?(?:spec\.)?")
ENV_TIERS = (
    {"dev", "development", "test", "qa", "sandbox", "demo"},
    {"staging", "stage", "uat", "preprod", "pre-prod"},
    {"prod", "production"},
)
# Field slots of resource-level risk entries, as opposed to field paths.
RESOURCE_FIELDS = ("", "switch", "added", "removed", "modified")
SECURITY_VERBS = {"added": "new", "removed": "removed", "modified": "changed"}
LABELS = {"spec.replicas": "Replicas", "spec.minReadySeconds": "Minimum ready time"}
RESOURCE_LEAF = re.compile(r"(requests|limits)\.([A-Za-z0-9./-]+)")
RESOURCE_NAMES = {"cpu": "CPU", "memory": "memory"}
RESOURCE_ORDER = {"cpu": 0, "memory": 1}
ALL_CLEAR = "✅ No risky changes found."
CONTAINER_LABELS = {
    "image": "Container image",
    "readinessProbe": "Readiness probe",
    "livenessProbe": "Liveness probe",
    "startupProbe": "Startup probe",
    "resources": "CPU and memory",
    "env": "Environment variables",
    "envFrom": "Environment variables",
}


def require(condition):
    if not condition:
        raise ValueError("Invalid report or workflow provenance.")


def array(value, n):
    require(type(value) is list and len(value) <= n)
    return value


def words(value, n):
    require(len(array(value, n)) == n and all(type(x) is str and len(x) <= 150_000 for x in value))


def validate(report):
    require(
        type(report) is dict
        and set(report)
        == {"counts", "targets", "changes", "errors", "truncated", "risks", "risks_omitted"}
    )
    omitted = report["risks_omitted"]
    require(type(omitted) is int and 0 <= omitted <= 10_000_000)
    counts = report["counts"]
    require(
        type(counts) is dict
        and set(counts) == set(STATUSES)
        and all(type(n) is int and 0 <= n <= 10_000_000 for n in counts.values())
    )
    require(type(report["truncated"]) is bool)
    actual = Counter()
    for change in array(report["changes"], 512):
        require(
            type(change) is dict
            and set(change) - {"hunks"} == {"target", "app", "env", "resource", "status", "fields"}
        )
        words([change[k] for k in ("target", "app", "env")], 3)
        words(change["resource"], 4)
        require(change["status"] in STATUSES)
        actual[change["status"]] += 1
        for row in array(change["fields"], 256):
            words(row, 3)
        if "hunks" in change:
            hunks = array(change["hunks"], 1024)
            require(
                hunks
                and all(
                    type(line) is str and line and "\n" not in line and "\r" not in line
                    for line in hunks
                )
            )
            require(sum(map(len, hunks)) <= 60_000 and HUNK_HEADER.fullmatch(hunks[0]))
            require(all(line[0] in " +-" or HUNK_HEADER.fullmatch(line) for line in hunks))
    require(
        all(
            actual[k] <= counts[k] if report["truncated"] else actual[k] == counts[k]
            for k in STATUSES
        )
    )
    for entry in array(report["targets"], 256):
        words(entry, 2)
        require(entry[1] in ("Added", "Removed"))
    for entry in array(report["risks"], MAX_RISKS):
        words(entry, 11)
        require(entry[0] in CATEGORIES)
    for entry in array(report["errors"], 256):
        words(entry, 3)
        require(entry[0] in ("base", "head"))


def escape(value):
    # Encode Markdown, HTML, pipes, mentions, bidi controls and line breaks.
    return "".join(
        c if c.isascii() and (c.isalnum() or c in " ._/-") else f"&#{ord(c)};" for c in value
    )


def code(value):
    return "<code>" + escape(value) + "</code>"


def literal(value):
    # Keep untrusted values on one visible line, including in legacy field-only reports.
    out = []
    for c in value:
        if not c.isprintable():
            out.append(ascii(c)[1:-1])
        elif c in "<>@":
            out.append(f"\\u{ord(c):04x}")
        else:
            out.append(c)
    return "".join(out)


def resource_patch(change):
    group, kind, ns, name = change["resource"]
    parts = [change["target"], ns or "_cluster", kind + ("." + group if group else ""), name]
    path = "rendered/" + "/".join(quote(p, safe="") for p in parts) + ".yaml"
    hunks = change.get("hunks", [])
    if not hunks:
        # Earlier artifacts and very large resources retain the exact semantic field changes.
        path += ".fields"
        before, after = (
            [
                f"{literal(row[0])}: {literal(row[side])}"
                for row in change["fields"]
                if row[side] != "∅"
            ]
            for side in (1, 2)
        )
        hunks = list(unified_diff(before, after, lineterm=""))[2:]
    blocks = []
    if hunks:
        old = "/dev/null" if change["status"] == "Added" else "a/" + path
        new = "/dev/null" if change["status"] == "Removed" else "b/" + path
        lines = [f"--- {old}", f"+++ {new}"]
        lines.extend(line if HUNK_HEADER.fullmatch(line) else literal(line) for line in hunks)
        body = "\n".join(lines)
        longest = max((len(s) for s in re.findall(r"`{3,}", body)), default=2)
        fence = "`" * (longest + 1)
        blocks.append(f"{fence}diff\n{body}\n{fence}")
    masked = [code(field) for field, old, new in change["fields"] if old == new == "[redacted]"]
    if masked:
        blocks.append("Changed protected fields · " + ", ".join(masked))
    return "\n\n".join(blocks)


def sensitive(change):
    group, kind, _, _ = change["resource"]
    return (
        (
            group == "rbac.authorization.k8s.io"
            and kind in {"Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"}
        )
        or (group == "networking.k8s.io" and kind == "NetworkPolicy")
        or kind == "Secret"
        or any("securityContext" in row[0] for row in change["fields"])
    )


def plain(display, limit=80):
    # A JSON display string as readable text: string quotes dropped, long values clipped.
    try:
        value = json.loads(display)
    except ValueError:
        value = None
    return clip(value if isinstance(value, str) else display, limit)


def clip(text, limit):
    # Keep the head and the tail, where image tags and digests differ.
    if len(text) <= limit:
        return text
    return text[: limit // 2] + "…" + text[len(text) - (limit - limit // 2 - 1) :]


def env_ranks(envs):
    # Natural environment order: dev-like, staging-like, prod-like, then unknown labels.
    def tier(env):
        return next((i for i, names in enumerate(ENV_TIERS) if env.lower() in names), 3)

    ordered = sorted(dict.fromkeys(envs), key=tier)
    return {env: i for i, env in enumerate(ordered)}


def shown(display, limit=80):
    return "removed" if display == "∅" else escape(literal(plain(display, limit)))


def short_field(path):
    match = CONTAINER_FIELD.fullmatch(path)
    if match:
        return match[1]
    return path[SHORT_PREFIX.match(path).end() :] or path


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


def with_unit(path, display):
    # Kubernetes "...Seconds" fields hold plain integers; show them as "5s".
    if path.endswith("Seconds") and re.fullmatch(r"-?[0-9]+", display):
        return json.dumps(display + "s")
    return display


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


def summary_rows(changes, risks):
    apps = list(dict.fromkeys([*(c["app"] for c in changes), *(e[1] for e in risks)]))
    envs = env_ranks([*(c["env"] for c in changes), *(e[2] for e in risks)])

    def rank(app, env):
        return apps.index(app), envs[env]

    risky = {(tuple(e[3:8]), None if e[8] in RESOURCE_FIELDS else e[8]) for e in risks}
    idents = {ident for ident, _ in risky}
    rows = {}

    def add(key, label, place, order, touched, leaf=None):
        row = rows.setdefault(key, {"label": label, "places": {}, "risky": False, "order": order})
        row["order"] = min(row["order"], order)
        row["risky"] |= touched
        leaves = row["places"].setdefault(place, [])
        if leaf and leaf not in leaves:
            leaves.append(leaf)

    by_target = {}
    for change in changes:
        by_target.setdefault(change["target"], []).append(change)
    for target, items in by_target.items():
        paired, refs = switches([(c["resource"], c["status"], c["fields"]) for c in items])
        halves = {*paired, *paired.values()}
        for change in items:
            resource = tuple(change["resource"])
            kind = resource[1]
            place = (change["app"], change["env"])
            ident = (target, *resource)
            touched = (ident, None) in risky
            status = change["status"]
            if status != "Modified":
                # The alert already names an added or removed resource it flags.
                if resource not in halves and not touched:
                    label = f"{code(kind)} {status.lower()}"
                    add(("status", kind, status), label, place, (0, ""), ident in idents)
                continue
            containers = {describe(row[0])[2] for row in change["fields"]} - {None}
            for path, before, after in change["fields"]:
                hit = touched or (ident, path) in risky
                new = refs.get((resource, path))
                if new:
                    label = f"{new[1]} content changed (new generated name)"
                    add(("switch", new[1]), label, place, (0, ""), hit or (target, *new) in idents)
                    continue
                label, leaf, container = describe(path)
                if container and len(containers) > 1:
                    leaf = f"{container}.{leaf}" if leaf else container
                before, after = (with_unit(path, value) for value in (before, after))
                add(("field", kind, label), label, place, (1, path), hit, (leaf, before, after))

    kinds = Counter(key[2] for key in rows if key[0] == "field")
    result = []
    for key, row in sorted(rows.items(), key=lambda kv: (not kv[1]["risky"], kv[1]["order"])):
        label = row["label"]
        if key[0] == "field" and kinds[label] > 1:
            label += f" ({code(key[1])})"
        values = {place: tuple(leaves) for place, leaves in row["places"].items()}
        if len(set(values.values())) > 1:
            result.append((label, where_text(values, rank)))
            continue
        leaves = next(iter(values.values()))
        if leaves:
            label += (": " if any(leaf for leaf, _, _ in leaves) else " ") + render(leaves)
        result.append((label, where_text(dict.fromkeys(values, ()), rank)))
    return result


def risk_line(entry, limit):
    category, app, env, target, _group, kind, _ns, name, field, before, after = entry

    def c(value):
        # The same encoding as table values, so control and bidi characters stay inert.
        return "<code>" + escape(literal(clip(value, limit))) + "</code>"

    def values():
        old = "" if before == "∅" else c(plain(before, limit)) + " "
        return f"{c(short_field(field))} {old}→ {c(plain(after, limit))}"

    if category == "security":
        if not kind:
            text = f"Security: removes {c(after)}"
        elif field == "switch":
            text = f"Security: Secret content changed (new generated name) {c(name)}"
        elif field in SECURITY_VERBS:
            text = f"Security: {SECURITY_VERBS[field]} {c(kind)} {c(name)}"
        else:
            text = f"Security: {c(kind)} {c(name)}" + (" " + values() if field else "")
    elif category == "scale-down":
        text = "Scale down: " + values()
    else:
        text = f"Removed: {c(kind)} {c(name)}" if kind else f"Removed: target {c(target)}"
    return f"> - {text} · {c(app)} · {c(env)}"


def alert(risks, limit=80, omitted=0):
    lines = ["> [!WARNING]", "> **Needs a careful look**"]
    lines.extend(risk_line(entry, limit) for entry in risks[:MAX_ALERTS])
    more = max(0, len(risks) - MAX_ALERTS) + omitted
    if more:
        lines.append(f"> - +{more} more")
    return "\n".join(lines)


def resource_detail(change):
    group, kind, ns, name = change["resource"]
    ident = " / ".join(
        code(s) for s in (kind + ("." + group if group else ""), ns or "(cluster)", name)
    )
    title = f"{change['status']} · {ident}"
    if sensitive(change):
        title += " · security-sensitive"
    sections = []
    if change["fields"] and not change.get("hunks"):
        sections.append(
            "| Field | Before | After |\n|---|---|---|\n"
            + "\n".join(
                "| " + " | ".join(code(v) if v != "∅" else "Absent" for v in row) + " |"
                for row in change["fields"]
            )
        )
    patch = resource_patch(change)
    if patch:
        sections.append(patch)
    if not sections:
        return "- " + title
    return f"**{title}**\n\n" + "\n\n".join(sections)


def markdown(report, head=None):
    validate(report)
    total = sum(report["counts"].values())
    errors, risks, targets = report["errors"], report["risks"], report["targets"]
    omitted = report["risks_omitted"]
    places = {(c["app"], c["env"]) for c in report["changes"]} | {(e[1], e[2]) for e in risks}
    parts = [MARKER, "### Kubernetes manifest review"]
    if total or errors or risks or omitted:
        line = f"**{plural(total, 'resource')} changed**"
        if places:
            apps = len({app for app, _ in places})
            envs = len({env for _, env in places})
            line += f" · {plural(apps, 'app')} · {plural(envs, 'environment')}"
        parts.append(line + (f" · head {code(head[:7])}" if head else ""))
    else:
        parts.append("No semantic changes found in rendered resources.")
        if head:
            parts.append(f"Reviewed head {code(head[:7])}")
    caution = [
        "> [!CAUTION]",
        "> Comparison incomplete. Failed targets are excluded from the counts.",
    ]
    caution += [
        f"> - {code(side)} / {code(name)} — {code(message)}" for side, name, message in errors
    ]
    inventory = "**Target inventory**\n\n" + "\n".join(
        f"- {status} {code(name)}" for name, status in targets
    )
    notices = ("\n".join(caution) if errors else "") + "\n\n" + (inventory if targets else "")
    warning = alert(risks, omitted=omitted) if risks or omitted else ""
    if len(warning.encode()) > 20_000:
        warning = alert(risks, 12, omitted)
    if total and not (risks or omitted or errors):
        warning = ALL_CLEAR
    if len(notices.encode()) <= 30_000:
        parts += ["\n".join(caution) if errors else "", warning, inventory if targets else ""]
    else:
        count = (
            f"{len(errors)} errors and {len(targets)} inventory changes. See the redacted artifact."
        )
        parts += ["\n".join([*caution[:2], "> " + count]) if errors else count, warning]
    top = "\n\n".join(part for part in parts if part)
    limit_note = "\n\nField details exceed the review limit. Narrow the target set for a detailed comparison."
    if report["truncated"]:
        return top + limit_note
    if not report["changes"]:
        return top

    rows = summary_rows(report["changes"], risks)
    table = "| What changed | Where |\n|---|---|\n" + "\n".join(f"| {w} | {p} |" for w, p in rows)
    groups = {}
    for change in report["changes"]:
        groups.setdefault(tuple(change[k] for k in ("app", "env", "target")), []).append(change)
    # One collapsible per environment, so each diff is a single click away.
    details = ["#### Full diffs"]
    ranks = env_ranks(env for _, env, _ in groups)
    for (app, env, target), changes in sorted(groups.items(), key=lambda kv: ranks[kv[0][1]]):
        summary = f"{code(app)} · {code(env)}"
        if target != f"{app}-{env}":
            summary += f" (target {code(target)})"
        summary += f" · {plural(len(changes), 'resource')}"
        body = "\n\n".join(resource_detail(change) for change in changes)
        details.append(f"<details><summary>{summary}</summary>\n\n{body}\n\n</details>")
    overview = top + "\n\n" + table
    full = "\n\n".join([overview, *details])
    if len(full.encode()) > 60_000:
        return (overview if len((overview + limit_note).encode()) <= 60_000 else top) + limit_note
    return full
