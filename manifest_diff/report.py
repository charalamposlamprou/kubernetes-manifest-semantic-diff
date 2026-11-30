"""Strict report protocol and the review comment built from it. Uses only the standard library."""

from collections import Counter

from .alerts import ALL_CLEAR, alert
from .details import HUNK_HEADER, full_diffs
from .markup import code
from .risk import CATEGORIES, MAX_RISKS, plural
from .summary import summary_rows

MARKER = "<!-- kubernetes-manifest-semantic-diff:v1 -->"
STATUSES = ("Added", "Modified", "Removed")
REPORT_KEYS = {"counts", "targets", "changes", "errors", "truncated", "risks", "risks_omitted"}
CHANGE_KEYS = {"target", "app", "env", "resource", "status", "fields"}
MAX_COUNT = 10_000_000
MAX_WORD = 150_000
# Rendered diff text per resource, the same bound patch.py applies.
MAX_HUNK_TEXT = 60_000
# Comment size budgets in UTF-8 bytes. GitHub's limit is 65,536 characters.
COMMENT_LIMIT = 60_000
ALERT_BUDGET = 20_000
NOTICE_BUDGET = 30_000
# A long alert is re-rendered with values clipped to this many characters.
SHORT_CLIP = 12
LIMIT_NOTE = (
    "\n\nField details exceed the review limit. Narrow the target set for a detailed comparison."
)


def require(condition):
    if not condition:
        raise ValueError("Invalid report or workflow provenance.")


def array(value, n):
    require(type(value) is list and len(value) <= n)
    return value


def words(value, n):
    require(len(array(value, n)) == n and all(type(x) is str and len(x) <= MAX_WORD for x in value))


def count(value):
    return type(value) is int and 0 <= value <= MAX_COUNT


def validate_hunks(hunks):
    hunks = array(hunks, 1024)
    require(
        hunks
        and all(
            type(line) is str and line and "\n" not in line and "\r" not in line for line in hunks
        )
    )
    require(sum(map(len, hunks)) <= MAX_HUNK_TEXT and HUNK_HEADER.fullmatch(hunks[0]))
    require(all(line[0] in " +-" or HUNK_HEADER.fullmatch(line) for line in hunks))


def validate(report):
    require(type(report) is dict and set(report) == REPORT_KEYS)
    require(count(report["risks_omitted"]))
    counts = report["counts"]
    require(
        type(counts) is dict and set(counts) == set(STATUSES) and all(map(count, counts.values()))
    )
    require(type(report["truncated"]) is bool)
    actual = Counter()
    for change in array(report["changes"], 512):
        require(type(change) is dict and set(change) - {"hunks"} == CHANGE_KEYS)
        words([change[k] for k in ("target", "app", "env")], 3)
        words(change["resource"], 4)
        require(change["status"] in STATUSES)
        actual[change["status"]] += 1
        for row in array(change["fields"], 256):
            words(row, 3)
        if "hunks" in change:
            validate_hunks(change["hunks"])
    # A truncated report lists fewer changes than it counts; a complete one lists them all.
    if report["truncated"]:
        require(all(actual[k] <= counts[k] for k in STATUSES))
    else:
        require(all(actual[k] == counts[k] for k in STATUSES))
    for entry in array(report["targets"], 256):
        words(entry, 2)
        require(entry[1] in ("Added", "Removed"))
    for entry in array(report["risks"], MAX_RISKS):
        words(entry, 11)
        require(entry[0] in CATEGORIES)
    for entry in array(report["errors"], 256):
        words(entry, 3)
        require(entry[0] in ("base", "head"))


def counts_line(report, head):
    total = sum(report["counts"].values())
    if not (total or report["errors"] or report["risks"] or report["risks_omitted"]):
        lines = ["No semantic changes found in rendered resources."]
        return lines + ([f"Reviewed head {code(head[:7])}"] if head else [])
    places = {(c["app"], c["env"]) for c in report["changes"]}
    places |= {(entry[1], entry[2]) for entry in report["risks"]}
    line = f"**{plural(total, 'resource')} changed**"
    if places:
        apps = len({app for app, _ in places})
        envs = len({env for _, env in places})
        line += f" · {plural(apps, 'app')} · {plural(envs, 'environment')}"
    return [line + (f" · head {code(head[:7])}" if head else "")]


def caution_box(errors):
    lines = [
        "> [!CAUTION]",
        "> Comparison incomplete. Failed targets are excluded from the counts.",
    ]
    return lines + [
        f"> - {code(side)} / {code(name)} — {code(message)}" for side, name, message in errors
    ]


def warning_box(report):
    risks, omitted = report["risks"], report["risks_omitted"]
    if not (risks or omitted):
        if sum(report["counts"].values()) and not report["errors"]:
            return ALL_CLEAR
        return ""
    warning = alert(risks, omitted=omitted)
    if len(warning.encode()) > ALERT_BUDGET:
        warning = alert(risks, SHORT_CLIP, omitted)
    return warning


def notices(report):
    # Errors, warnings and target inventory, summarised when the lists are very long.
    errors, targets = report["errors"], report["targets"]
    caution = caution_box(errors)
    inventory = "**Target inventory**\n\n" + "\n".join(
        f"- {status} {code(name)}" for name, status in targets
    )
    warning = warning_box(report)
    full = ("\n".join(caution) if errors else "") + "\n\n" + (inventory if targets else "")
    if len(full.encode()) <= NOTICE_BUDGET:
        return ["\n".join(caution) if errors else "", warning, inventory if targets else ""]
    summary = (
        f"{len(errors)} errors and {len(targets)} inventory changes. See the redacted artifact."
    )
    return ["\n".join([*caution[:2], "> " + summary]) if errors else summary, warning]


def markdown(report, head=None):
    validate(report)
    parts = [MARKER, "### Kubernetes manifest review", *counts_line(report, head), *notices(report)]
    top = "\n\n".join(part for part in parts if part)
    if report["truncated"]:
        return top + LIMIT_NOTE
    if not report["changes"]:
        return top

    rows = summary_rows(report["changes"], report["risks"])
    table = "| What changed | Where |\n|---|---|\n" + "\n".join(f"| {w} | {p} |" for w, p in rows)
    overview = top + "\n\n" + table
    full = "\n\n".join([overview, *full_diffs(report["changes"])])
    if len(full.encode()) <= COMMENT_LIMIT:
        return full
    # Drop the diffs first, then the table; the header and the warning box always stay.
    return (
        overview if len((overview + LIMIT_NOTE).encode()) <= COMMENT_LIMIT else top
    ) + LIMIT_NOTE
