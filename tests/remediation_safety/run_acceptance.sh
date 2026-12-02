#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Acceptance driver for the OpenSCAP safe-remediation feature (UID 63752).
#
# Contract (from the task):
#   1. Three existing-style XCCDF profiles are remediated;
#   2. each profile is remediated twice in a row;
#   3. the two runs give identical per-rule results and leave the target
#      filesystem fingerprint unchanged (repeated execution must not break
#      already fixed configuration);
#   4. the item that fails after partial mutation is rolled back item-by-item
#      and explicitly marked failed-rolled-back in every report;
#   5. the runner stays compatible with ordinary profile selection and with a
#      stock OpenSCAP XCCDF fixture that has no safety markers.
#
# Usage: bash tests/remediation_safety/run_acceptance.sh
# Optional env: OSCAP_SAFE_ACCEPTANCE_WORK (work directory, default inside
# the suite directory), OSCAP_SAFE_ACCEPTANCE_KEEP=1.

set -u

SUITE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# SUITE_DIR is <repo>/tests/remediation_safety -> repository root is two up.
REPO_ROOT="$(cd "$SUITE_DIR/../.." && pwd)"
TOOL="$REPO_ROOT/utils/oscap-safe-remediate"
LIB="$REPO_ROOT/utils/oscap_remediation_safety_lib.sh"
CHECKER="$SUITE_DIR/check_acceptance.py"
FIXTURES="$SUITE_DIR/fixtures"
BENCH="$FIXTURES/benchmark.xml"
PRISTINE="$FIXTURES/target-pristine"
STOCK_XCCDF="$REPO_ROOT/tests/API/XCCDF/unittests/test_remediation_simple.xccdf.xml"
EVIDENCE="$REPO_ROOT/artifacts/acceptance"
WORK="${OSCAP_SAFE_ACCEPTANCE_WORK:-$SUITE_DIR/.work}"

# /tmp is a small shared tmpfs on the evaluation host; keep all scratch data
# on the workspace filesystem.
mkdir -p "$WORK/tmp" "$EVIDENCE/latest"
export TMPDIR="$WORK/tmp"

LOG="$EVIDENCE/acceptance-$(date +%Y%m%d-%H%M%S).log"

main() {
	echo "=== oscap-safe-remediate acceptance ==="
	echo "repo root : $REPO_ROOT"
	echo "tool      : $TOOL"
	echo "work dir  : $WORK"
	echo "log       : $LOG"

	command -v python3 >/dev/null 2>&1 || { echo "FATAL: python3 required"; return 1; }
	[ -x "$TOOL" ] || chmod +x "$TOOL"
	[ -r "$LIB" ] || { echo "FATAL: missing $LIB"; return 1; }
	[ -r "$BENCH" ] || { echo "FATAL: missing $BENCH"; return 1; }

	python3 - "$TOOL" "$CHECKER" <<'PY' || { echo "FATAL: python syntax check failed"; return 1; }
import ast
import sys
for path in sys.argv[1:]:
    with open(path, encoding="utf-8") as handle:
        ast.parse(handle.read(), filename=path)
PY
	bash -n "$LIB" || { echo "FATAL: bash syntax check failed for lib"; return 1; }
	bash -n "$FIXTURES/naive_repeat_fix.sh" || { echo "FATAL: naive fixture syntax error"; return 1; }
	echo "preflight: syntax checks OK"

	# Fresh work area for every acceptance run.
	rm -rf "$WORK"
	mkdir -p "$WORK/tmp" "$EVIDENCE/latest"
	export TMPDIR="$WORK/tmp"

	echo
	echo "--- profile listing (compatibility with standard XCCDF profiles) ---"
	python3 "$TOOL" --benchmark "$BENCH" --list-profiles \
		| tee "$WORK/list-profiles.out"

	# ------------------------------------------------------------------
	# Negative control: a naive non-idempotent script run twice raw.
	# ------------------------------------------------------------------
	echo
	echo "--- negative control: raw non-idempotent script, two runs ---"
	NAIVE_TARGET="$WORK/naive-target"
	cp -a "$PRISTINE" "$NAIVE_TARGET"
	bash "$FIXTURES/naive_repeat_fix.sh" "$NAIVE_TARGET"
	grep -c '^naive-fix-applied$' "$NAIVE_TARGET/etc/oscap-safe/naive.log" > "$WORK/naive-run1.count"
	bash "$FIXTURES/naive_repeat_fix.sh" "$NAIVE_TARGET"
	grep -c '^naive-fix-applied$' "$NAIVE_TARGET/etc/oscap-safe/naive.log" > "$WORK/naive-run2.count"
	echo "naive marker counts: run1=$(cat "$WORK/naive-run1.count") run2=$(cat "$WORK/naive-run2.count")"

	# ------------------------------------------------------------------
	# The three acceptance profiles, each remediated twice.
	# ------------------------------------------------------------------
	local plan="$WORK/plan.json"
	{
		printf '{\n'
		printf '  "fixtures_dir": "%s",\n' "$FIXTURES"
		printf '  "profiles": [\n'
	} > "$plan"

	local profiles=(
		"base|xccdf_org.openscap.uid63752_profile_base|0,0|false|xccdf_org.openscap.uid63752_rule_sysctl_ip_forward,xccdf_org.openscap.uid63752_rule_sshd_permit_root"
		"hardened|xccdf_org.openscap.uid63752_profile_hardened|0,0|false|xccdf_org.openscap.uid63752_rule_sysctl_ip_forward,xccdf_org.openscap.uid63752_rule_sshd_permit_root,xccdf_org.openscap.uid63752_rule_motd_banner,xccdf_org.openscap.uid63752_rule_feature_ini_lib"
		"resilience|xccdf_org.openscap.uid63752_profile_resilience|2,2|true|xccdf_org.openscap.uid63752_rule_resilience_notice,xccdf_org.openscap.uid63752_rule_broken_partial_failure,xccdf_org.openscap.uid63752_rule_verify_fail_hook,xccdf_org.openscap.uid63752_rule_dir_snapshot"
	)

	local first=1
	for entry in "${profiles[@]}"; do
		IFS='|' read -r short pid rcs expect_fail rules_csv <<< "$entry"
		echo
		echo "=== profile $short ($pid) ==="

		local pdir="$WORK/$short"
		local target="$pdir/target"
		mkdir -p "$pdir"
		cp -a "$PRISTINE" "$target"

		# Emit plan entry for the independent checker.
		[ $first -eq 1 ] || printf ',\n' >> "$plan"
		first=0
		printf '    {"short": "%s", "profile_id": "%s", "expected_rc": [%s], "expect_failure": %s, "expected_rules": [' \
			"$short" "$pid" "${rcs//,/, }" "$expect_fail" >> "$plan"
		local r first_rule=1
		IFS=',' read -ra rule_ids <<< "$rules_csv"
		for r in "${rule_ids[@]}"; do
			[ $first_rule -eq 1 ] || printf ', ' >> "$plan"
			first_rule=0
			printf '"%s"' "$r" >> "$plan"
		done
		printf ']}' >> "$plan"

		local run rc
		for run in 1 2; do
			local rdir="$pdir/run$run"
			mkdir -p "$rdir"
			echo "--- $short run $run ---"
			python3 "$TOOL" \
				--benchmark "$BENCH" \
				--profile "$pid" \
				--target-root "$target" \
				--state-dir "$rdir/state" \
				--report-json "$rdir/report.json" \
				--report-txt "$rdir/report.txt" \
				--results-xccdf "$rdir/result.xml" \
				--lib "$LIB" \
				--timeout 60 \
				> "$rdir/tool.stdout" 2>&1
			rc=$?
			echo "$rc" > "$rdir/tool.rc"
			echo "tool exit code: $rc (expected $(echo "$rcs" | cut -d, -f$run))"
			tail -n 12 "$rdir/tool.stdout"
			python3 "$CHECKER" fingerprint --root "$target" --out "$rdir/tree.fingerprint"
		done
	done
	printf '\n  ]\n}\n' >> "$plan"
	python3 -c "import json,sys; json.load(open('$plan'))" || { echo "FATAL: plan.json invalid"; return 1; }

	# ------------------------------------------------------------------
	# Compatibility smoke: stock OpenSCAP fixture without profiles/markers.
	# ------------------------------------------------------------------
	echo
	echo "--- compatibility smoke: stock test_remediation_simple.xccdf.xml ---"
	local stock_dir="$WORK/stock/run1"
	local stock_target="$WORK/stock-target"
	mkdir -p "$stock_dir" "$stock_target"
	python3 "$TOOL" \
		--benchmark "$STOCK_XCCDF" \
		--all-rules \
		--target-root "$stock_target" \
		--state-dir "$stock_dir/state" \
		--report-json "$stock_dir/report.json" \
		--report-txt "$stock_dir/report.txt" \
		--lib "$LIB" \
		--timeout 60 \
		> "$stock_dir/tool.stdout" 2>&1
	echo $? > "$stock_dir/tool.rc"
	tail -n 10 "$stock_dir/tool.stdout"

	# ------------------------------------------------------------------
	# Independent assertions.
	# ------------------------------------------------------------------
	echo
	echo "--- acceptance assertions ---"
	python3 "$CHECKER" check --work "$WORK" --evidence-dir "$EVIDENCE/latest"
	local checker_rc=$?

	# Preserve the complete work area (reports, fingerprints, snapshots, logs)
	# as evidence under artifacts/ where the platform collects results.
	rm -rf "$EVIDENCE/latest/work"
	cp -a "$WORK" "$EVIDENCE/latest/work" 2>/dev/null || true

	if [ "$checker_rc" -eq 0 ]; then
		echo
		echo "ACCEPTANCE_RESULT: PASS"
	else
		echo
		echo "ACCEPTANCE_RESULT: FAIL (checker exit $checker_rc)"
	fi
	return "$checker_rc"
}

main "$@" 2>&1 | tee "$LOG"
PIPE_RC=${PIPESTATUS[0]}
echo "Full log: $LOG"
exit "$PIPE_RC"
