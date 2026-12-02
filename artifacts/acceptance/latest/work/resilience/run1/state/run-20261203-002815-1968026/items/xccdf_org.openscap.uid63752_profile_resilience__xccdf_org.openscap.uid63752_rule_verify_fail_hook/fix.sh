# @oscap-safe: snapshot=etc/rollback-probe/conf.txt
# @oscap-safe: verify=grep -q '^key=desired$' etc/rollback-probe/conf.txt
# @oscap-safe: rollback=printf 'custom-rollback-hook-ran\n' > etc/rollback-probe/hook.log
# @oscap-safe: timeout=30
set -euo pipefail
echo 'key=changed-but-wrong' > "${OSCAP_SAFE_TARGET_ROOT}/etc/rollback-probe/conf.txt"
exit 0
    
