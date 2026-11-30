"""Per-environment diffs below the summary table. Uses only the standard library."""

import re
from difflib import unified_diff
from urllib.parse import quote

from .markup import code, literal
from .risk import plural
from .summary import env_ranks

HUNK_HEADER = re.compile(r"@@ -[0-9]+(?:,[0-9]+)? \+[0-9]+(?:,[0-9]+)? @@")
RBAC_KINDS = {"Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"}


def sensitive(change):
    group, kind, _, _ = change["resource"]
    return (
        (group == "rbac.authorization.k8s.io" and kind in RBAC_KINDS)
        or (group == "networking.k8s.io" and kind == "NetworkPolicy")
        or kind == "Secret"
        or any("securityContext" in row[0] for row in change["fields"])
    )


def field_hunks(change):
    # Earlier artifacts and very large resources retain the exact semantic field changes.
    before, after = (
        [f"{literal(row[0])}: {literal(row[side])}" for row in change["fields"] if row[side] != "∅"]
        for side in (1, 2)
    )
    return list(unified_diff(before, after, lineterm=""))[2:]


def fenced_diff(change, path, hunks):
    old = "/dev/null" if change["status"] == "Added" else "a/" + path
    new = "/dev/null" if change["status"] == "Removed" else "b/" + path
    lines = [f"--- {old}", f"+++ {new}"]
    lines.extend(line if HUNK_HEADER.fullmatch(line) else literal(line) for line in hunks)
    body = "\n".join(lines)
    # A fence longer than any backtick run inside, so a value can't close the block.
    longest = max((len(s) for s in re.findall(r"`{3,}", body)), default=2)
    fence = "`" * (longest + 1)
    return f"{fence}diff\n{body}\n{fence}"


def resource_patch(change):
    group, kind, ns, name = change["resource"]
    parts = [change["target"], ns or "_cluster", kind + ("." + group if group else ""), name]
    path = "rendered/" + "/".join(quote(p, safe="") for p in parts) + ".yaml"
    hunks = change.get("hunks", [])
    if not hunks:
        path += ".fields"
        hunks = field_hunks(change)
    blocks = [fenced_diff(change, path, hunks)] if hunks else []
    masked = [code(field) for field, old, new in change["fields"] if old == new == "[redacted]"]
    if masked:
        blocks.append("Changed protected fields · " + ", ".join(masked))
    return "\n\n".join(blocks)


def field_table(change):
    rows = (
        "| " + " | ".join(code(v) if v != "∅" else "Absent" for v in row) + " |"
        for row in change["fields"]
    )
    return "| Field | Before | After |\n|---|---|---|\n" + "\n".join(rows)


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
        sections.append(field_table(change))
    patch = resource_patch(change)
    if patch:
        sections.append(patch)
    if not sections:
        return "- " + title
    return f"**{title}**\n\n" + "\n\n".join(sections)


def full_diffs(changes):
    # One collapsible per environment, so each diff is a single click away.
    groups = {}
    for change in changes:
        groups.setdefault((change["app"], change["env"], change["target"]), []).append(change)
    ranks = env_ranks(env for _, env, _ in groups)
    sections = ["#### Full diffs"]
    for (app, env, target), items in sorted(groups.items(), key=lambda kv: ranks[kv[0][1]]):
        summary = f"{code(app)} · {code(env)}"
        if target != f"{app}-{env}":
            summary += f" (target {code(target)})"
        summary += f" · {plural(len(items), 'resource')}"
        body = "\n\n".join(resource_detail(change) for change in items)
        sections.append(f"<details><summary>{summary}</summary>\n\n{body}\n\n</details>")
    return sections
