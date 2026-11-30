"""Join inventories by target name and compare successful renders in memory."""

import json
import os
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from itertools import islice

from .config import inventory
from .input import Problem
from .patch import capture_pair, yaml_hunks
from .risk import CATEGORIES, MAX_RISKS, PRODUCTION_DEFAULTS, assess
from .semantic import encoded, fields, flatten, index, pod_container_path, reveal

STATUSES = ("Added", "Modified", "Removed")
MAX_REPORT = 200_000
# Renders run as subprocesses, so threads overlap them. Each isolated render is capped at one
# CPU and 512 MiB, so this many at once fits a standard GitHub-hosted runner.
WORKERS = min(4, os.cpu_count() or 1)


def serialise(value):
    # The artifact's exact text. The size budget measures this same encoding.
    return json.dumps(value, ensure_ascii=False, allow_nan=False)


def risk_rows(left, right, group, kind, shown):
    # Rows for the risk rules with protected values unmasked, and the paths whose values stay
    # hidden: a path shown as redacted, anything under one, and any row the masked comparison
    # does not show as is (masked list keys change row titles).
    masked = [path for path, *values in shown if "[redacted]" in values]
    if not masked:
        return shown, set()
    visible = set(map(tuple, shown))
    raw = list(fields(reveal(left), reveal(right), group, kind))
    hidden = {
        path
        for path, *values in raw
        if (path, *values) not in visible
        or any(path == m or path.startswith((m + ".", m + "[")) for m in masked)
    }
    return raw, hidden


def render_docs(renderer, root, target):
    docs = flatten(renderer.render(root, target))
    if target.type == "helm":
        repeat = flatten(renderer.render(root, target))
        if sorted(map(encoded, docs)) != sorted(map(encoded, repeat)):
            raise Problem(
                "Helm output varied between renders. Remove random or time-dependent templates."
            )
    return docs


def in_order(tasks, workers):
    # Runs tasks concurrently, at most `workers` at a time, and yields their futures in task
    # order. Only a window of results is held, which bounds memory for large inventories.
    tasks = iter(tasks)
    with ThreadPoolExecutor(workers) as pool:
        pending = deque(pool.submit(task) for task in islice(tasks, workers))
        while pending:
            future = pending.popleft()
            task = next(tasks, None)
            if task is not None:
                pending.append(pool.submit(task))
            yield future


def compare(base, head, renderer):
    errors = []
    inventories = []
    policies = set()
    productions = []
    for side, root in [("base", base), ("head", head)]:
        try:
            targets, policy, production = inventory(root)
            policies.update(policy)
            productions.append(production)
        except Problem as exc:
            errors.append([side, "inventory", str(exc)])
            targets = {}
            productions.append(frozenset())
        except OSError:
            errors.append(
                [
                    side,
                    "inventory",
                    "Unable to read revision files. Check paths and file permissions.",
                ]
            )
            targets = {}
            productions.append(frozenset())
        inventories.append(targets)
    report = {
        "counts": dict.fromkeys(STATUSES, 0),
        "targets": [],
        "errors": errors,
        "changes": [],
        "truncated": False,
        "risks": [],
        "risks_omitted": 0,
    }
    if errors:
        return report
    patterns = [
        tuple(s.replace("~1", "/").replace("~0", "~") for s in p[1:].split("/")) for p in policies
    ]
    known = set()
    left, right = inventories
    budget = 0
    snapshots = []
    remaining_context = 1_000_000
    risks = []
    effective = productions[0] | productions[1]
    names = sorted(left.keys() | right.keys())
    sides = [("base", base, left), ("head", head, right)]
    # Renders overlap; indexing, redaction and errors stay sequential in name and side order.
    renders = in_order(
        (
            (lambda root=root, target=targets[name]: render_docs(renderer, root, target))
            for name in names
            for _, root, targets in sides
            if name in targets
        ),
        WORKERS,
    )
    for name in names:
        if name not in left or name not in right:
            report["targets"].append([name, "Added" if name in right else "Removed"])
        indexes = []
        for side, _, targets in sides:
            if name not in targets:
                indexes.append({})
                continue
            target = targets[name]
            try:
                docs = next(renders).result()
                indexes.append(
                    index(docs, target.namespace, patterns, known, target.cluster_scoped)
                )
            except Problem as exc:
                errors.append([side, name, f"{target.type}: {exc}"])
        if len(indexes) != 2:
            continue
        a, b = indexes
        target = right.get(name) or left[name]
        production = any(
            t.env.lower() in effective
            or (
                t.discovered
                and PRODUCTION_DEFAULTS & {s.lower() for s in t.path.relative_to(r).parts}
            )
            for t, r in ((left.get(name), base), (right.get(name), head))
            if t
        )
        items = []
        hidden = {}
        for key in sorted(a.keys() | b.keys()):
            group, kind, ns, resource = key
            rows = []
            all_rows = []
            if key not in a:
                status = "Added"
            elif key not in b:
                status = "Removed"
            else:
                status = "Modified"
                all_rows = list(fields(a[key], b[key], group, kind))
                if not all_rows:
                    continue
                raw, hidden[key] = risk_rows(a[key], b[key], group, kind, all_rows)
                items.append((key, status, raw))
                for field in all_rows:
                    if len(rows) >= 256 or budget > 100_000:
                        report["truncated"] = True
                        break
                    rows.append(list(field))
                    budget += sum(len(v) for v in field)
                # Counts stay complete when the field-detail budget is exhausted.
            if status == "Added" and pod_container_path(group, kind):
                # New workloads have no field rows; their risky settings are read from the object.
                shown = list(fields({}, b[key], group, kind))
                raw, hidden[key] = risk_rows({}, b[key], group, kind, shown)
                items.append((key, status, raw))
            elif status != "Modified":
                items.append((key, status, []))
            report["counts"][status] += 1
            if len(report["changes"]) >= 512 or budget > 100_000:
                report["truncated"] = True
                continue
            report["changes"].append(
                {
                    "app": target.app,
                    "env": target.env,
                    "target": name,
                    "resource": [group, kind, ns, resource],
                    "status": status,
                    "fields": rows,
                }
            )
            if remaining_context:
                pair = capture_pair(a.get(key), b.get(key), remaining_context)
                if pair is not None:
                    snapshots.append((report["changes"][-1], pair, group, kind))
                    remaining_context -= sum(map(len, pair))
        risks += assess(target.app, target.env, name, production, items, name not in right, hidden)
    # Also suppress repeated literals outside designated paths, including JSON-escaped forms.
    literals = sorted(known | {encoded(v)[1:-1] for v in known}, key=len, reverse=True)

    def scrub(item):
        if isinstance(item, str):
            for literal in literals:
                if literal and literal in item:
                    return "[redacted]"
            return item
        if isinstance(item, list):
            return [scrub(x) for x in item]
        if isinstance(item, dict):
            return {scrub(k): scrub(v) for k, v in item.items()}
        return item

    risks.sort(key=lambda entry: CATEGORIES.index(entry[0]))
    report["risks_omitted"] = max(0, len(risks) - MAX_RISKS)
    risks = risks[:MAX_RISKS]

    def clip(value):
        value = scrub(value)
        return value if len(value) <= 200 else value[:200] + "…"

    # Clip after scrubbing so a cut cannot split a secret literal past the match.
    report["risks"] = [
        [entry[0], *map(scrub, entry[1:8]), *map(clip, entry[8:])] for entry in risks
    ]
    for change in report["changes"]:
        for key in ("app", "env", "target", "resource", "fields"):
            change[key] = scrub(change[key])
    for entry in report["targets"]:
        entry[0] = scrub(entry[0])
    for error in errors:
        error[1] = scrub(error[1])
    for change, pair, group, kind in snapshots:
        hunks = yaml_hunks(pair, scrub, group, kind)
        if hunks:
            change["hunks"] = hunks

    def size():
        return len(serialise(report).encode())

    if size() > MAX_REPORT:
        report["changes"] = []
        report["truncated"] = True
    # Risks are ordered security, scale-down, removed, so the tail goes first.
    excess = size() - MAX_REPORT
    while excess > 0 and report["risks"]:
        excess -= len(serialise(report["risks"].pop()).encode()) + 2
        report["risks_omitted"] += 1
    while report["risks"] and size() > MAX_REPORT:
        report["risks"].pop()
        report["risks_omitted"] += 1
    return report
