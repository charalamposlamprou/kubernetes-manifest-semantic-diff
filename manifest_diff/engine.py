"""Join inventories by target name and compare successful renders in memory."""

from itertools import chain

from .config import inventory
from .input import Problem
from .patch import capture_pair, yaml_hunks
from .semantic import encoded, fields, flatten, index

STATUSES = ("Added", "Modified", "Removed")
MIN_SUBSTRING = 8


def compare(base, head, renderer):
    errors = []
    inventories = []
    policies = set()
    for side, root in [("base", base), ("head", head)]:
        try:
            targets, policy = inventory(root)
            policies.update(policy)
        except Problem as exc:
            errors.append([side, "inventory", str(exc)])
            targets = {}
        except OSError:
            errors.append(
                [
                    side,
                    "inventory",
                    "Unable to read revision files. Check paths and file permissions.",
                ]
            )
            targets = {}
        inventories.append(targets)
    report = {
        "counts": dict.fromkeys(STATUSES, 0),
        "targets": [],
        "errors": errors,
        "changes": [],
        "truncated": False,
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
    for name in sorted(left.keys() | right.keys()):
        if name not in left or name not in right:
            report["targets"].append([name, "Added" if name in right else "Removed"])
        indexes = []
        for side, root, targets in [("base", base, left), ("head", head, right)]:
            try:
                if name not in targets:
                    indexes.append({})
                else:
                    target = targets[name]
                    docs = flatten(renderer.render(root, target))
                    if target.type == "helm":
                        repeat = flatten(renderer.render(root, target))
                        if sorted(map(encoded, docs)) != sorted(map(encoded, repeat)):
                            raise Problem(
                                "Helm output varied between renders. Remove random or time-dependent templates."
                            )
                    indexes.append(
                        index(docs, target.namespace, patterns, known, target.cluster_scoped)
                    )
            except Problem as exc:
                errors.append([side, name, f"{targets[name].type}: {exc}"])
        if len(indexes) != 2:
            continue
        a, b = indexes
        target = right.get(name) or left[name]
        for key in sorted(a.keys() | b.keys()):
            group, kind, ns, resource = key
            rows = []
            if key not in a:
                status = "Added"
            elif key not in b:
                status = "Removed"
            else:
                status = "Modified"
                differences = iter(fields(a[key], b[key], group, kind))
                first = next(differences, None)
                if first is None:
                    continue
                for field in chain((first,), differences):
                    if len(rows) >= 256 or budget > 100_000:
                        report["truncated"] = True
                        break
                    rows.append(list(field))
                    budget += sum(len(v) for v in field)
                # Counts stay complete when the field-detail budget is exhausted.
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
    # Also suppress repeated literals outside designated paths, including JSON-escaped forms.
    # Short values such as "1" or "true" occur inside unrelated text, so they match whole values.
    long = {v for v in known if len(v) >= MIN_SUBSTRING}
    exact = {f for v in known - long for f in (v, encoded(v))}
    literals = sorted(long | {encoded(v)[1:-1] for v in long}, key=len, reverse=True)

    def scrub(item):
        if isinstance(item, str):
            if item in exact:
                return "[redacted]"
            for literal in literals:
                if literal and literal in item:
                    return "[redacted]"
            return item
        if isinstance(item, list):
            return [scrub(x) for x in item]
        if isinstance(item, dict):
            return {scrub(k): scrub(v) for k, v in item.items()}
        return item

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
    if len(encoded(report).encode()) > 200_000:
        report["changes"] = []
        report["truncated"] = True
    return report
