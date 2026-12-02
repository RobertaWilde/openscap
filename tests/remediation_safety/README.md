# Safe, idempotent OpenSCAP remediation (UID 63752)

This directory contains the acceptance suite for the transactional
remediation layer added to OpenSCAP:

- `utils/oscap-safe-remediate` — profile-driven remediation runner with
  pre-execution checks, per-item snapshots/rollback and structured reports.
- `utils/oscap_remediation_safety_lib.sh` — Bash library sourced by fix
  scripts for extra backups and idempotent line/key edits.
- `utils/oscap-safe-remediate.8` — manual page.
- `tests/remediation_safety/run_acceptance.sh` — one-command acceptance
  driver.
- `tests/remediation_safety/check_acceptance.py` — independent assertion
  checker (also provides the tree fingerprint subcommand).
- `tests/remediation_safety/fixtures/benchmark.xml` — one standard XCCDF 1.2
  benchmark with exactly **three profiles**; the resilience profile contains
  three injected failure modes (non-zero exit after multi-path mutation,
  zero-exit fix that fails post-verification with a custom rollback hook, and
  a recursive directory snapshot rollback).
- `tests/remediation_safety/fixtures/target-pristine/` — the simulated target
  root copied for every profile.
- `tests/remediation_safety/fixtures/naive_repeat_fix.sh` — negative control
  that reproduces the original bug (an unconditional append script that corrupts
  state on repeated execution).

## Run the acceptance

```bash
bash tests/remediation_safety/run_acceptance.sh
```

The script is self-contained (Python 3 + Bash + coreutils only; no build of
OpenSCAP required). It writes its scratch area under
`tests/remediation_safety/.work/` (never the small shared `/tmp` tmpfs) and
keeps evidence logs/reports under `artifacts/acceptance/`.

It is also registered as a CTest test (`add_oscap_test("run_acceptance.sh")`),
so a configured OpenSCAP build runs it with `ctest -R remediation_safety`.

## What the acceptance proves

| Requirement | How it is verified |
| --- | --- |
| Idempotency + pre-execution check | Each of the three profiles runs twice. On run 2 every healthy rule reports `compliant` / `skipped-precheck` and its fix script is not executed. |
| Two runs identical, no breakage | Per-rule status/action/rollback signatures of run 1 and run 2 must match; a SHA-256 + mode + symlink fingerprint of the whole target root captured after each run must be byte-identical. |
| Three existing-style profiles | `profile_base` (2 rules), `profile_hardened` (`extends` base + 2 rules, proving profile inheritance compatibility) and `profile_resilience` (healthy item + injected failing item). Profile selection uses standard XCCDF `<Profile>`/`<select>`/`@extends`. |
| Per-item rollback on partial failure | Three failing rules cover: `rule_broken_partial_failure` (two marker-snapshotted files + one library-backed created file, exit 1), `rule_verify_fail_hook` (fix exits 0 but the verify command fails; snapshot restored and the custom `rollback=` hook runs), and `rule_dir_snapshot` (recursive `snapshot_dir` restores a modified file and removes a file created inside the directory). Every rollback is checksum-verified and recorded. |
| Failed item marked | The item is `failed-rolled-back` in `report.json`, shown as `[FAIL-RB]` in `report.txt`, emitted as XCCDF `rule-result/result = error` with an explanatory message in `result.xml`, and recorded in `journal.jsonl` with `"verified": true`. The runner exits `2` for the partial profile. |
| Other items unaffected | The healthy sibling rule in the resilience profile is `fixed` on run 1 and skipped on run 2; the base rules inherited by `profile_hardened` are applied in that profile's own target copy. |
| Compatibility with existing content | The same driver runs unmodified against the stock `tests/API/XCCDF/unittests/test_remediation_simple.xccdf.xml` via `--all-rules` (no profiles, no markers) and its `touch`/`chmod` fix takes effect in the fake target root. The safety markers are shell comments, so the fixture benchmark remains ordinary XCCDF consumable by `oscap xccdf eval --remediate`. |
| Bug reproduction control | The naive append-only script run raw twice produces two appended lines, demonstrating the repeated-execution corruption the safety layer prevents. |

The final line `ACCEPTANCE_RESULT: PASS` and the checker line
`CHECKER_RESULT: PASS` indicate success; the driver exits non-zero otherwise.

## Using the safety model with real content

Add optional directives inside a shell `<fix>` body (they are comments to
stock `oscap`):

```xml
<fix system="urn:xccdf:fix:script:sh">
# @oscap-safe: snapshot=etc/sysctl.conf
# @oscap-safe: precheck=grep -Eq '^net.ipv4.ip_forward = 1' etc/sysctl.conf
# @oscap-safe: verify=grep -Eq '^net.ipv4.ip_forward = 1' etc/sysctl.conf
set -euo pipefail
...
</fix>
```

Then run:

```bash
oscap-safe-remediate -b /path/to/benchmark.xml -p xccdf_..._profile_id \
    --target-root / --state-dir /var/lib/oscap-safe-remediate \
    --report-json /var/log/oscap-safe-remediate.json \
    --results-xccdf /var/log/oscap-safe-remediate-results.xml
```

For offline remediation against a mounted root, pass `--target-root /mnt/target`
(or the chroot root) and keep marker paths relative to that root.
