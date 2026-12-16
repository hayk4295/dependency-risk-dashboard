#!/usr/bin/env python3
"""Compare a local dependency inventory with a supplied synthetic catalog."""
from __future__ import annotations

import argparse
import collections
import json
from pathlib import Path
import re
import sys

TOKEN = re.compile(r"[a-z0-9][a-z0-9_.-]{0,79}\Z")
VERSION = re.compile(r"(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\Z", re.ASCII)
RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def version(raw):
    if not isinstance(raw, str) or not VERSION.fullmatch(raw):
        return None
    return tuple(map(int, raw.split(".")))


def require(condition, context):
    if not condition:
        raise ValueError(context)


def rows(doc, field):
    require(isinstance(doc, dict) and isinstance(doc.get(field), list), f"expected a {field} array")
    return doc[field]


def package_key(row, context):
    require(isinstance(row, dict), f"{context}: expected an object")
    key = (row.get("ecosystem"), row.get("package"))
    require(all(isinstance(item, str) and TOKEN.fullmatch(item) for item in key),
            f"{context}: invalid ecosystem/package identifier")
    return key


def compile_catalog(doc):
    catalog = {}
    ids = set()
    for index, row in enumerate(rows(doc, "coverage"), 1):
        label = f"coverage row {index}"
        key = package_key(row, label)
        status = row.get("status")
        require(status in ("checked", "unavailable"), f"{label}: unsupported coverage status")
        require(key not in catalog, f"{label}: duplicate package coverage")
        items = row.get("advisories", [])
        require(isinstance(items, list), f"{label}: advisories must be an array")
        require(status == "checked" or not items, f"{label}: unavailable coverage cannot list advisories")
        parsed = []
        for number, item in enumerate(items, 1):
            where = f"{label}, advisory {number}"
            require(isinstance(item, dict), f"{where}: expected an object")
            identifier, severity = item.get("id"), item.get("severity")
            require(isinstance(identifier, str) and TOKEN.fullmatch(identifier),
                    f"{where}: invalid advisory ID")
            require(identifier not in ids, f"{where}: duplicate advisory ID")
            ids.add(identifier)
            require(isinstance(severity, str) and severity in RANK, f"{where}: invalid severity")
            lower, upper = version(item.get("introduced")), version(item.get("fixed"))
            require(lower is not None and upper is not None and lower < upper,
                    f"{where}: expected an increasing numeric introduced/fixed interval")
            parsed.append((lower, upper, identifier, severity, item["fixed"]))
        catalog[key] = (status, parsed)
    return catalog


def report(inventory, advisory_catalog):
    catalog = compile_catalog(advisory_catalog)
    results = []
    seen = set()
    actions = {
        "catalog_absent": "Obtain a catalog that covers this exact ecosystem and package.",
        "catalog_unavailable": "Restore catalog coverage; do not treat this as a pass.",
        "unsupported_version": "Verify the installed version with an ecosystem-native comparator.",
        "outside_ranges": "No overlap in this supplied catalog; verify coverage before release.",
        "matched_range": "Check the suggested fixed version and test the update in staging.",
    }
    for index, row in enumerate(rows(inventory, "dependencies"), 1):
        label = f"inventory row {index}"
        key = package_key(row, label)
        release, scope = row.get("version"), row.get("scope")
        require(isinstance(release, str) and 0 < len(release) <= 100 and release.isprintable(),
                f"{label}: expected a printable version string")
        require(scope in ("runtime", "development"), f"{label}: scope must be runtime or development")
        unique = (*key, release, scope)
        require(unique not in seen, f"{label}: duplicate inventory entry")
        seen.add(unique)
        installed = version(release)
        matches = []
        checks = []
        if installed is None:
            checks.append("unsupported_version")
        if key not in catalog:
            checks.append("catalog_absent")
        elif catalog[key][0] != "checked":
            checks.append("catalog_unavailable")
        if not checks:
            matches = [{"id": identifier, "severity": severity, "fixed": fixed}
                       for lower, upper, identifier, severity, fixed in catalog[key][1]
                       if lower <= installed < upper]
        matches.sort(key=lambda match: (-RANK[match["severity"]], match["id"]))
        status = "flagged" if matches else "unknown" if checks else "no_catalog_match"
        reason = "matched_range" if matches else checks[0] if checks else "outside_ranges"
        results.append({"ecosystem": key[0], "package": key[1], "version": release, "scope": scope,
                        "status": status, "reasons": checks or [reason],
                        "advisories": matches, "action": actions[reason]})

    def priority(row):
        # Order by source severity, then prefer runtime over development for ties.
        band = -RANK[row["advisories"][0]["severity"]] if row["advisories"] else (
            1 if row["status"] == "unknown" else 2)
        return (band, row["scope"] != "runtime", row["ecosystem"], row["package"], row["version"])

    results.sort(key=priority)
    totals = collections.Counter(item["status"] for item in results)
    return {"summary": {key: totals[key] for key in ("flagged", "unknown", "no_catalog_match")},
            "results": results}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("catalog", type=Path)
    parser.add_argument("--json", action="store_true", help="emit structured JSON")
    parser.add_argument("--gate", action="store_true", help="exit 1 on high/critical matches or any unknown")
    args = parser.parse_args(argv)
    try:
        result = report(json.loads(args.inventory.read_text(encoding="utf-8")),
                        json.loads(args.catalog.read_text(encoding="utf-8")))
    except (ValueError, OSError, UnicodeError) as exc:
        print(f"Input error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print("Supplied catalog assessment:", ", ".join(f"{count} {status}"
                                                        for status, count in result["summary"].items()))
        for row in result["results"]:
            heading = f"{row['ecosystem']}/{row['package']} {row['version']} [{row['scope']}]"
            matches = ", ".join(f"{a['id']} ({a['severity']}, fixed boundary {a['fixed']})"
                                for a in row["advisories"])
            print(f"{heading}: {row['status']} | {matches or ', '.join(row['reasons'])}")
            print(f"  {row['action']}")
    if args.gate and any(row["status"] == "unknown" or
                         any(RANK[a["severity"]] >= RANK["high"] for a in row["advisories"])
                         for row in result["results"]):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
