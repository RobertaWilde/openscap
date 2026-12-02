#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Independent acceptance checker for oscap-safe-remediate.

Consumes the work directory produced by run_acceptance.sh and verifies the
acceptance contract from the task statement:

  * three profiles are remediated twice in a row;
  * run 1 and run 2 produce identical per-rule results and identical target
    filesystem fingerprints (no breakage on repeat);
  * already-compliant items are skipped by the pre-execution check on run 2;
  * the deliberately failing item is rolled back (all mutations undone) and
    explicitly marked failed-rolled-back in JSON, text and XCCDF reports;
  * the tool also works with an existing stock OpenSCAP XCCDF fixture that has
    no profiles and no safety markers (profile/content compatibility).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

XCCDF_NS = "http://checklists.nist.gov/xccdf/1.2"

STATUS_COMPLIANT = "compliant"
STATUS_FIXED = "fixed"
STATUS_FAILED_ROLLED_BACK = "failed-rolled-back"
STATUS_FAILED = "failed"
STATUS_ERROR = "error"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def fingerprint(root: Path) -> list[str]:
    lines = []
    for current, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(filenames):
            path = Path(current) / name
            rel = path.relative_to(root).as_posix()
            mode = stat.S_IMODE(path.lstat().st_mode)
            if path.is_symlink():
                lines.append(f"L {os.readlink(path)} {rel}")
            elif path.is_file():
                lines.append(f"F {mode:04o} {sha256_file(path)} {rel}")
    return sorted(lines)


def cmd_fingerprint(args) -> int:
    root = Path(args.root).resolve()
    lines = fingerprint(root)
    Path(args.out).write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    print(f"fingerprint: {len(lines)} entries from {root} -> {args.out}")
    return 0


class Checker:
    def __init__(self, work: Path, evidence: Path | None):
        self.work = work
        self.evidence = evidence
        self.checks: list[tuple[bool, str]] = []

    def check(self, condition: bool, label: str, detail: str = "") -> None:
        self.checks.append((bool(condition), label + (f" -- {detail}" if detail and not condition else "")))
        print(f"{'PASS' if condition else 'FAIL'}: {label}" + (f"\n       {detail}" if detail and not condition else ""))

    def load_json(self, path: Path):
        with path.open(encoding="utf-8") as handle:
            return json.load(handle)

    def read(self, path: Path) -> str:
        return path.read_text(encoding="utf-8")

    def signature(self, report: dict) -> list[tuple]:
        sig = []
        for profile in report["profiles"]:
            for item in profile["items"]:
                rb = item.get("rollback")
                rb_sig = None
                if rb:
                    rb_sig = (rb.get("performed"), rb.get("verified"),
                              tuple(rb.get("restored", [])), tuple(rb.get("problems", [])))
                sig.append((item["rule_id"], item["status"], item["action"],
                            item["exit_code"], item["reason"], rb_sig))
        return sig

    @staticmethod
    def outcome_class(status: str) -> str:
        if status in (STATUS_FIXED, STATUS_COMPLIANT):
            return "compliant"
        if status == STATUS_FAILED_ROLLED_BACK:
            return STATUS_FAILED_ROLLED_BACK
        return "failure"

    def outcome_signature(self, report: dict) -> list[tuple]:
        """Stable contract of a remediation run: final rule outcome classes.

        A rule that is fixed on the first run and reported
        'compliant/skipped-precheck' on the second run has the same final
        outcome ('compliant'); the label transition is the idempotency proof
        checked separately per run.
        """
        sig = []
        for profile in report["profiles"]:
            for item in profile["items"]:
                rb = item.get("rollback") or {}
                rb_class = (rb.get("performed"), rb.get("verified")) if rb else None
                sig.append((item["rule_id"], self.outcome_class(item["status"]), rb_class))
        return sig

    def failure_parity(self, report1: dict, report2: dict) -> list[str]:
        """Return human-readable mismatches for failed-rolled-back items."""
        def index(report):
            out = {}
            for profile in report["profiles"]:
                for item in profile["items"]:
                    if item["status"] == STATUS_FAILED_ROLLED_BACK:
                        rb = item.get("rollback") or {}
                        out[item["rule_id"]] = (
                            item["status"], item["action"], item["exit_code"],
                            item["reason"], rb.get("performed"), rb.get("verified"),
                            tuple(sorted(rb.get("restored", []))), tuple(rb.get("problems", [])),
                        )
            return out
        first, second = index(report1), index(report2)
        mismatches = []
        if set(first) != set(second):
            mismatches.append(f"failed-item set differs: run1={sorted(first)} run2={sorted(second)}")
        for rid in sorted(set(first) & set(second)):
            if first[rid] != second[rid]:
                mismatches.append(f"{rid}: run1={first[rid]} run2={second[rid]}")
        return mismatches

    def check_xccdf_result(self, path: Path, expectations: dict[str, str], label_prefix: str) -> None:
        if not path.is_file():
            self.check(False, f"{label_prefix}: XCCDF result exists", str(path))
            return
        try:
            root = ET.parse(path).getroot()
        except ET.ParseError as exc:
            self.check(False, f"{label_prefix}: XCCDF result parses", str(exc))
            return
        self.check(True, f"{label_prefix}: XCCDF result is well-formed XML")
        results = {}
        for rr in root.iter(f"{{{XCCDF_NS}}}rule-result"):
            rid = rr.get("idref")
            result_el = rr.find(f"{{{XCCDF_NS}}}result")
            message_el = rr.find(f"{{{XCCDF_NS}}}message")
            results[rid] = (result_el.text if result_el is not None else None,
                            message_el.text if message_el is not None else "")
        for rid, expected in expectations.items():
            actual = results.get(rid)
            self.check(actual is not None and actual[0] == expected,
                       f"{label_prefix}: XCCDF {rid} -> {expected}",
                       f"actual={actual}")

    def run(self) -> int:
        plan = self.load_json(self.work / "plan.json")
        fixtures = Path(plan["fixtures_dir"])
        pristine = fixtures / "target-pristine"

        self.check((self.work / "list-profiles.out").is_file(),
                   "profile listing artifact exists")
        if (self.work / "list-profiles.out").is_file():
            listing = self.read(self.work / "list-profiles.out")
            for profile in plan["profiles"]:
                self.check(profile["profile_id"] in listing,
                           f"--list-profiles contains {profile['short']} profile")

        for profile in plan["profiles"]:
            short = profile["short"]
            pdir = self.work / short
            self._check_profile(profile, pdir, pristine)

        self._check_naive_control(plan)
        self._check_stock_fixture(plan)
        return self._summary()

    def _check_profile(self, profile: dict, pdir: Path, pristine: Path) -> None:
        short = profile["short"]
        pid = profile["profile_id"]
        print(f"\n=== Profile {short}: {pid} ===")
        reports = {}
        for run in (1, 2):
            rdir = pdir / f"run{run}"
            rc_file = rdir / "tool.rc"
            report_file = rdir / "report.json"
            self.check(rc_file.is_file() and report_file.is_file(),
                       f"{short} run{run}: runner artifacts present")
            if not (rc_file.is_file() and report_file.is_file()):
                continue
            rc = int(self.read(rc_file).strip())
            expected_rc = profile["expected_rc"][run - 1]
            self.check(rc == expected_rc,
                       f"{short} run{run}: exit code {rc} == expected {expected_rc}",
                       self.read(rdir / "tool.stdout")[-800:] if (rdir / "tool.stdout").is_file() else "")
            report = self.load_json(report_file)
            reports[run] = report
            self.check(len(report["profiles"]) == 1
                       and report["profiles"][0]["profile_id"] == pid,
                       f"{short} run{run}: report targets the requested profile")
            rule_ids = [item["rule_id"] for item in report["profiles"][0]["items"]]
            self.check(rule_ids == profile["expected_rules"],
                       f"{short} run{run}: selected rule order matches profile definition",
                       f"got {rule_ids}")
            fp_file = rdir / "tree.fingerprint"
            self.check(fp_file.is_file(), f"{short} run{run}: tree fingerprint captured")
            txt = self.read(rdir / "report.txt") if (rdir / "report.txt").is_file() else ""
            self.check(bool(txt.strip()), f"{short} run{run}: text report generated")
            if profile.get("expect_failure"):
                self._check_failure_marking(short, run, rdir, report, txt)
            else:
                self._check_good_run(short, run, rdir, report)
            self.check_xccdf_result(rdir / "result.xml",
                                    self._xccdf_expectations(profile, run, report),
                                    f"{short} run{run}")

        if 1 in reports and 2 in reports:
            outcome1 = self.outcome_signature(reports[1])
            outcome2 = self.outcome_signature(reports[2])
            self.check(outcome1 == outcome2,
                       f"{short}: two consecutive runs converge to identical per-rule compliance outcomes",
                       f"run1={outcome1}\nrun2={outcome2}")
            parity = self.failure_parity(reports[1], reports[2])
            self.check(not parity,
                       f"{short}: failed/rolled-back items behave identically on both runs",
                       "; ".join(parity))
            fp1 = self.read(pdir / "run1" / "tree.fingerprint") if (pdir / "run1" / "tree.fingerprint").is_file() else None
            fp2 = self.read(pdir / "run2" / "tree.fingerprint") if (pdir / "run2" / "tree.fingerprint").is_file() else None
            self.check(fp1 is not None and fp1 == fp2,
                       f"{short}: target filesystem fingerprint identical after run1 and run2 (no breakage)")
            comparison = {"profile": short, "outcome_run1": outcome1,
                          "outcome_run2": outcome2, "fingerprint_identical": fp1 == fp2,
                          "failure_parity_mismatches": parity}
            if self.evidence:
                (self.evidence / f"{short}-run-comparison.json").write_text(
                    json.dumps(comparison, ensure_ascii=False, indent=2, default=str),
                    encoding="utf-8")

        self._check_target_content(profile, pdir / "target", pristine)

    def _check_good_run(self, short: str, run: int, rdir: Path, report: dict) -> None:
        items = {item["rule_id"]: item for item in report["profiles"][0]["items"]}
        for rid, item in items.items():
            if run == 1:
                self.check(item["status"] == "fixed" and item["action"] == "executed",
                           f"{short} run1: {rid} fixed",
                           f"status={item['status']} action={item['action']} reason={item['reason']}")
            else:
                self.check(item["status"] == "compliant"
                           and item["action"] == "skipped-precheck",
                           f"{short} run2: {rid} skipped by pre-execution check (idempotent)",
                           f"status={item['status']} action={item['action']}")

    def _check_failure_marking(self, short: str, run: int, rdir: Path,
                               report: dict, txt: str) -> None:
        broken_id = "xccdf_org.openscap.uid63752_rule_broken_partial_failure"
        notice_id = "xccdf_org.openscap.uid63752_rule_resilience_notice"
        verify_fail_id = "xccdf_org.openscap.uid63752_rule_verify_fail_hook"
        dir_snapshot_id = "xccdf_org.openscap.uid63752_rule_dir_snapshot"
        items = {item["rule_id"]: item for item in report["profiles"][0]["items"]}
        notice = items.get(notice_id)
        broken = items.get(broken_id)
        if run == 1:
            self.check(notice is not None and notice["status"] == "fixed",
                       f"{short} run{run}: healthy sibling item still fixed independently")
        else:
            self.check(notice is not None and notice["status"] == "compliant"
                       and notice["action"] == "skipped-precheck",
                       f"{short} run{run}: healthy sibling skipped on repeat")
        self.check(broken is not None, f"{short} run{run}: broken item present in report")
        if broken is None:
            return
        self.check(broken["status"] == "failed-rolled-back",
                   f"{short} run{run}: failing item marked failed-rolled-back",
                   f"status={broken['status']} reason={broken['reason']}")
        rb = broken.get("rollback") or {}
        self.check(rb.get("performed") is True and rb.get("verified") is True
                   and not rb.get("problems"),
                   f"{short} run{run}: rollback performed and verified",
                   json.dumps(rb, ensure_ascii=False)[:600])
        restored = " ".join(rb.get("restored", []))
        self.check("broken/app.conf" in restored and "broken/nested/state.ini" in restored
                   and "created-by-fix.conf" in restored,
                   f"{short} run{run}: all three mutated paths restored/removed",
                   restored)
        self.check("[FAIL-RB]" in txt and broken_id in txt,
                   f"{short} run{run}: text report marks the failed item with FAIL-RB")
        item_dir = Path(broken["item_dir"])
        manifest = item_dir / "snapshots" / "manifest.jsonl"
        lib_manifest = item_dir / "snapshots" / "lib-manifest.tsv"
        self.check(manifest.is_file() and len(self.read(manifest).strip().splitlines()) >= 2,
                   f"{short} run{run}: runner snapshot manifest records pre-fix state")
        self.check(lib_manifest.is_file() and "created-by-fix.conf" in self.read(lib_manifest),
                   f"{short} run{run}: library backup manifest covers the created path")
        journal_path = item_dir.parents[1] / "journal.jsonl"
        if not journal_path.is_file():
            candidates = list((Path(report["state_dir"])).glob("run-*/journal.jsonl"))
            journal_path = candidates[0] if candidates else journal_path
        if journal_path.is_file():
            journal_text = self.read(journal_path)
            self.check('"kind": "rollback"' in journal_text and '"verified": true' in journal_text,
                       f"{short} run{run}: journal records verified rollback event")
        else:
            self.check(False, f"{short} run{run}: journal found", str(journal_path))

        for extra_id, label in ((verify_fail_id, "verify-failure branch + custom hook"),
                                (dir_snapshot_id, "directory snapshot branch")):
            extra = items.get(extra_id)
            self.check(extra is not None
                       and extra["status"] == STATUS_FAILED_ROLLED_BACK
                       and (extra.get("rollback") or {}).get("verified") is True
                       and not (extra.get("rollback") or {}).get("problems"),
                       f"{short} run{run}: {label} rolled back and marked",
                       json.dumps(extra, ensure_ascii=False)[:500] if extra else "missing item")
        hook_item = items.get(verify_fail_id)
        if hook_item and hook_item.get("rollback"):
            self.check(hook_item["rollback"].get("hook_rc") == 0,
                       f"{short} run{run}: custom rollback hook executed successfully")

    def _xccdf_expectations(self, profile: dict, run: int, report: dict) -> dict[str, str]:
        expectations = {}
        for item in report["profiles"][0]["items"]:
            if item["status"] == STATUS_FIXED:
                expectations[item["rule_id"]] = "fixed"
            elif item["status"] == STATUS_COMPLIANT:
                expectations[item["rule_id"]] = "pass"
            elif item["status"] == STATUS_FAILED_ROLLED_BACK:
                expectations[item["rule_id"]] = "error"
            else:
                expectations[item["rule_id"]] = "error"
        return expectations

    def _check_target_content(self, profile: dict, target: Path, pristine: Path) -> None:
        short = profile["short"]
        if short in ("base", "hardened"):
            sysctl = target / "etc/oscap-safe/sysctl.conf"
            sshd = target / "etc/oscap-safe/sshd_config"
            self.check(sysctl.is_file()
                       and any(line.strip() == "net.ipv4.ip_forward = 1" for line in self.read(sysctl).splitlines()),
                       f"{short} target: ip_forward set to 1 exactly")
            self.check(sshd.is_file()
                       and any(line.strip() == "PermitRootLogin no" for line in self.read(sshd).splitlines())
                       and not any(line.strip() == "PermitRootLogin yes" for line in self.read(sshd).splitlines()),
                       f"{short} target: PermitRootLogin replaced with no")
        if short == "hardened":
            motd = target / "etc/motd"
            ini = target / "etc/oscap-safe/extra/feature.ini"
            self.check(motd.is_file()
                       and self.read(motd).count("OSCAP-SAFE-BANNER: managed by OpenSCAP safe remediation") == 1,
                       "hardened target: MOTD banner present exactly once")
            self.check(ini.is_file()
                       and any(line.strip() == "enabled=true" for line in self.read(ini).splitlines()),
                       "hardened target: feature.ini enabled=true")
        if short == "resilience":
            broken_target = target / "etc/oscap-safe/broken"
            broken_pristine = pristine / "etc/oscap-safe/broken"
            for rel in ("app.conf", "nested/state.ini"):
                after = broken_target / rel
                before = broken_pristine / rel
                self.check(after.is_file() and self.read(after) == self.read(before),
                           f"resilience target: {rel} restored to pristine content")
                self.check(stat.S_IMODE(after.lstat().st_mode)
                           == stat.S_IMODE(before.lstat().st_mode),
                           f"resilience target: {rel} mode restored")
            created = broken_target / "created-by-fix.conf"
            self.check(not created.exists() and not created.is_symlink(),
                       "resilience target: file created by failing fix was removed by rollback")
            fp_after = fingerprint(broken_target) if broken_target.is_dir() else []
            fp_before = fingerprint(broken_pristine)
            self.check(fp_after == fp_before,
                       "resilience target: entire broken/ subtree fingerprint equals pristine",
                       f"after={fp_after}\nbefore={fp_before}")
            notice = target / "etc/oscap-safe/notice.txt"
            self.check(notice.is_file()
                       and "OSCAP-SAFE-NOTICE: resilience profile applied" in self.read(notice),
                       "resilience target: healthy sibling notice remains applied")
            probe_conf = target / "etc/rollback-probe/conf.txt"
            probe_conf_pristine = pristine / "etc/rollback-probe/conf.txt"
            self.check(probe_conf.is_file() and self.read(probe_conf) == self.read(probe_conf_pristine),
                       "resilience target: verify-failure item config restored to pristine")
            hook_log = target / "etc/rollback-probe/hook.log"
            self.check(hook_log.is_file() and "custom-rollback-hook-ran" in self.read(hook_log),
                       "resilience target: custom rollback hook left its deterministic marker")
            dir_after = target / "etc/dir-probe"
            dir_before = pristine / "etc/dir-probe"
            self.check((dir_after / "data.txt").is_file()
                       and self.read(dir_after / "data.txt") == self.read(dir_before / "data.txt"),
                       "resilience target: directory-snapshot data.txt restored")
            self.check(not (dir_after / "added.txt").exists(),
                       "resilience target: file created inside snapshotted directory removed")
            self.check(fingerprint(dir_after) == fingerprint(dir_before),
                       "resilience target: dir-probe subtree fingerprint equals pristine")

    def _check_naive_control(self, plan: dict) -> None:
        print("\n=== Negative control: non-idempotent raw script repeated ===")
        counts = plan.get("naive", {})
        run1 = self.work / "naive-run1.count"
        run2 = self.work / "naive-run2.count"
        if run1.is_file() and run2.is_file():
            c1, c2 = int(self.read(run1).strip()), int(self.read(run2).strip())
            self.check(c1 == 1, f"naive script run1 appends exactly one line (count={c1})")
            self.check(c2 == 2, f"naive script run2 duplicates the line (count={c2}) -- reproduces the reported bug class")
        log = self.work / "naive-target/etc/oscap-safe/naive.log"
        self.check(log.is_file() and self.read(log).count("naive-fix-applied") == 2,
                   "naive control log shows repeated mutation without a safety layer")

    def _check_stock_fixture(self, plan: dict) -> None:
        print("\n=== Compatibility: stock OpenSCAP remediation fixture (no profiles/markers) ===")
        rdir = self.work / "stock" / "run1"
        report_file = rdir / "report.json"
        rc_file = rdir / "tool.rc"
        self.check(report_file.is_file() and rc_file.is_file(), "stock fixture run artifacts present")
        if report_file.is_file():
            report = self.load_json(report_file)
            summary = report["summary"]
            self.check(summary["total"] == 1 and summary["fixed"] == 1,
                       "stock XCCDF fixture rule executed and fixed via --all-rules",
                       json.dumps(summary))
            target_file = self.work / "stock-target" / "test_file"
            self.check(target_file.is_file(), "stock fixture fix created test_file in target root")
            if target_file.is_file():
                self.check(stat.S_IMODE(target_file.lstat().st_mode) & 0o111 == 0,
                           "stock fixture fix chmod a-x took effect in target root")

    def _summary(self) -> int:
        passed = sum(1 for ok, _ in self.checks if ok)
        failed = len(self.checks) - passed
        print(f"\nCHECKER_RESULT: {'PASS' if failed == 0 else 'FAIL'} "
              f"({passed} passed, {failed} failed, {len(self.checks)} checks)")
        if self.evidence:
            self.evidence.mkdir(parents=True, exist_ok=True)
            (self.evidence / "checker-result.json").write_text(
                json.dumps({"passed": passed, "failed": failed,
                            "checks": [{"ok": ok, "label": label} for ok, label in self.checks]},
                           ensure_ascii=False, indent=2), encoding="utf-8")
        return 0 if failed == 0 else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command")
    fp = sub.add_parser("fingerprint", help="write a stable fingerprint of a tree")
    fp.add_argument("--root", required=True)
    fp.add_argument("--out", required=True)
    ck = sub.add_parser("check", help="run all acceptance assertions")
    ck.add_argument("--work", required=True)
    ck.add_argument("--evidence-dir", default=None)
    args = parser.parse_args(argv)
    if args.command == "fingerprint":
        return cmd_fingerprint(args)
    if args.command == "check":
        return Checker(Path(args.work), Path(args.evidence_dir) if args.evidence_dir else None).run()
    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
