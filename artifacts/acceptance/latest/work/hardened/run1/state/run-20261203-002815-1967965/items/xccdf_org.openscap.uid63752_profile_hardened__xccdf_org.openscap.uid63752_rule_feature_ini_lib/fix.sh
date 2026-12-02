# @oscap-safe: precheck=grep -Eq '^enabled[[:space:]]*=[[:space:]]*true([[:space:]]|$)' etc/oscap-safe/extra/feature.ini
# @oscap-safe: verify=grep -Eq '^enabled[[:space:]]*=[[:space:]]*true([[:space:]]|$)' etc/oscap-safe/extra/feature.ini
# @oscap-safe: timeout=30
set -euo pipefail
source "${OSCAP_REMEDIATION_LIB:?oscap remediation safety library is unavailable}"
ini="$(oscap_safe_target_path etc/oscap-safe/extra/feature.ini)"
oscap_safe_backup "$ini"
if grep -Eq '^enabled[[:space:]]*=' "$ini"; then
    sed -i -E 's|^enabled[[:space:]]*=.*|enabled=true|' "$ini"
else
    printf 'enabled=true\n' >> "$ini"
fi
    
