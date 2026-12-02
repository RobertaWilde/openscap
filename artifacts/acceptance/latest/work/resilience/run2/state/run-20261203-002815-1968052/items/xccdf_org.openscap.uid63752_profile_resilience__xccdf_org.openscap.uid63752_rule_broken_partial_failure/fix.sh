# @oscap-safe: snapshot=etc/oscap-safe/broken/app.conf
# @oscap-safe: snapshot=etc/oscap-safe/broken/nested/state.ini
# @oscap-safe: timeout=30
set -euo pipefail
source "${OSCAP_REMEDIATION_LIB:?oscap remediation safety library is unavailable}"
root="${OSCAP_SAFE_TARGET_ROOT:-.}"
app="$root/etc/oscap-safe/broken/app.conf"
state="$root/etc/oscap-safe/broken/nested/state.ini"
created="$root/etc/oscap-safe/broken/created-by-fix.conf"
# The created file does not exist yet; the library records a "missing" snapshot
# so rollback removes it after the failure.
oscap_safe_backup "$created" || true
# Mutation 1: rewrite an existing config value.
sed -i -E 's|^mode=.*|mode=BROKEN|' "$app"
# Mutation 2: create a new file.
printf 'this file was created by a failing fix\n' > "$created"
# Mutation 3: rewrite nested state.
sed -i -E 's|^level=.*|level=999|' "$state"
# Simulate the fix failing after partial application.
echo "rule_broken_partial_failure: simulated failure after partial mutation" >&2
exit 1
    
