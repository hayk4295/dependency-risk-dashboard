# Dependency Risk Dashboard

Review a release's dependency list against an already supplied advisory catalog.
This offline Python lab prioritizes version-range matches without turning gaps in
catalog coverage into false passes. Every package and advisory in the example is
fictional.

## Run

Use Python 3.10 or newer; no packages or services are required.

```sh
python risk_report.py inventory.example.json advisories.example.json
python risk_report.py inventory.example.json advisories.example.json --json --gate
python -m unittest discover -v
```

The first command reports **2 flagged, 3 unknown, and 1 no catalog match**.
The second command intentionally exits 1 for this example.

## Interpret a row

- **Flagged**: the installed version overlaps one or more supplied advisory
  ranges. Advisory severity ranks first; runtime beats development for a tie.
  A listed fixed boundary is the first version outside that particular interval,
  not a guarantee that another advisory will not match it.
- **Unknown**: the package is absent from the catalog, coverage was explicitly
  unavailable, or the version cannot be compared. Confirm coverage or the version
  with a native package manager before treating it as clear.
- **No catalog match**: this exact ecosystem/package was covered, the version was
  comparable, and no supplied range overlapped it. This is not proof of safety.

Exit **0** means a report was generated (and the optional gate passed);
**1** means `--gate` found a high/critical match or any unknown;
**2** means input/usage error. Lower-severity matches still appear in the report
when the gate passes. Do not infer runtime exploitability from the scope or score.

## Inputs and limits

Provide a JSON object with a `dependencies` array of `ecosystem`, `package`,
`version`, and `scope` (`runtime` or `development`). The catalog uses a
`coverage` array keyed by the exact same ecosystem/package, with status
`checked` or `unavailable`. Checked rows may carry advisory objects with
`id`, `severity`, `introduced`, and `fixed`. IDs are lowercase lab tokens;
this lab does not normalize names across ecosystems. Treat a checked row with
no advisories as "catalog reviewed, no entries supplied" rather than an empty
catalog for unlisted packages.

Only three nonnegative numeric components, `major.minor.patch`, are compared;
leading zeroes, prefixes, pre-releases, build suffixes, and ecosystem-specific
version rules are unsupported. Each advisory describes a single half-open
interval `introduced <= version < fixed`. Duplicate rows or advisory IDs and
invalid advisory intervals fail input validation. No repository access, scanning,
dependency discovery, network lookups, or automatic upgrades occur. This is not
a live vulnerability feed or a production SBOM parser.

## Try it

Copy the sample inventory and replace the runtime `imagine-reports` version
`1.9.0` with `1.10.0`. Predict which two advisory matches disappear from
that row and why `--gate` still exits 1. Re-run and check the unknown rows
before deciding what evidence you would request next.
