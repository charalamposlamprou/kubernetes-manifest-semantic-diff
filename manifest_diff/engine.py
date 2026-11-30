"""Join inventories by target name and compare successful renders in memory."""

from .config import inventory
from .input import Problem
from .patch import capture_pair, yaml_hunks
from .risk import CATEGORIES, MAX_RISKS, PRODUCTION_DEFAULTS, assess
from .semantic import encoded, fields, flatten, index

STATUSES = ("Added", "Modified", "Removed")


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
                items.append((key, status, all_rows))
                for field in all_rows:
                    if len(rows) >= 256 or budget > 100_000:
                        report["truncated"] = True
                        break
                    rows.append(list(field))
                    budget += sum(len(v) for v in field)
                # Counts stay complete when the field-detail budget is exhausted.
            if status != "Modified":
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
        risks += assess(target.app, target.env, name, production, items, name not in right)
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
    if len(risks) > MAX_RISKS:
        risks = risks[:MAX_RISKS]
        report["truncated"] = True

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
    if len(encoded(report).encode()) > 200_000:
        report["changes"] = []
        report["truncated"] = True
    return report
