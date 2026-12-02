# @oscap-safe: snapshot=etc/oscap-safe/notice.txt
# @oscap-safe: precheck=test -f etc/oscap-safe/notice.txt && grep -Fq 'OSCAP-SAFE-NOTICE: resilience profile applied' etc/oscap-safe/notice.txt
# @oscap-safe: verify=test -f etc/oscap-safe/notice.txt && grep -Fq 'OSCAP-SAFE-NOTICE: resilience profile applied' etc/oscap-safe/notice.txt
# @oscap-safe: timeout=30
set -euo pipefail
notice="${OSCAP_SAFE_TARGET_ROOT:-.}/etc/oscap-safe/notice.txt"
mkdir -p "$(dirname "$notice")"
printf 'OSCAP-SAFE-NOTICE: resilience profile applied\n' > "$notice"
    
