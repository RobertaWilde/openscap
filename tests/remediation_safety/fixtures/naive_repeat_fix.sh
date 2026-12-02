#!/usr/bin/env bash
# Negative control: a classic non-idempotent remediation script of the kind
# that breaks already-fixed configuration when executed repeatedly.
# It unconditionally appends one marker line to the target log file.
set -u
target_root="${1:?usage: naive_repeat_fix.sh TARGET_ROOT}"
log="$target_root/etc/oscap-safe/naive.log"
mkdir -p "$(dirname "$log")"
printf 'naive-fix-applied\n' >> "$log"
