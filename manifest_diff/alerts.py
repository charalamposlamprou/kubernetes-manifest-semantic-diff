"""The warning box at the top of a review. Uses only the standard library."""

import re

from .markup import inline, plain
from .risk import CONTAINER_FIELD, Risk

MAX_ALERTS = 20
ALL_CLEAR = "✅ No risky changes found."
SECURITY_VERBS = {"added": "new", "removed": "removed", "modified": "changed"}
SHORT_PREFIX = re.compile(r"(?:spec\.(?:jobTemplate\.spec\.)?template\.)?(?:spec\.)?")


def short_field(path):
    # A field path without its pod-template prefix, e.g. "replicas" or "resources.limits.cpu".
    match = CONTAINER_FIELD.fullmatch(path)
    if match:
        return match[1]
    return path[SHORT_PREFIX.match(path).end() :] or path


def risk_line(entry, limit):
    risk = Risk(*entry)

    def c(value):
        return inline(value, limit)

    def change():
        old = "" if risk.before == "∅" else c(plain(risk.before, limit)) + " "
        return f"{c(short_field(risk.field))} {old}→ {c(plain(risk.after, limit))}"

    if risk.category == "security":
        if not risk.kind:
            text = f"Security: removes {c(risk.after)}"
        elif risk.field == "switch":
            text = f"Security: Secret content changed (new generated name) {c(risk.name)}"
        elif risk.field in SECURITY_VERBS:
            text = f"Security: {SECURITY_VERBS[risk.field]} {c(risk.kind)} {c(risk.name)}"
        else:
            text = f"Security: {c(risk.kind)} {c(risk.name)}"
            if risk.field:
                text += " " + change()
    elif risk.category == "scale-down":
        text = "Scale down: " + change()
    elif risk.kind:
        text = f"Removed: {c(risk.kind)} {c(risk.name)}"
    else:
        text = f"Removed: target {c(risk.target)}"
    return f"> - {text} · {c(risk.app)} · {c(risk.env)}"


def alert(risks, limit=80, omitted=0):
    lines = ["> [!WARNING]", "> **Needs a careful look**"]
    lines.extend(risk_line(entry, limit) for entry in risks[:MAX_ALERTS])
    more = max(0, len(risks) - MAX_ALERTS) + omitted
    if more:
        lines.append(f"> - +{more} more")
    return "\n".join(lines)
