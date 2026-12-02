# @oscap-safe: snapshot=etc/motd
# @oscap-safe: precheck=grep -Fq 'OSCAP-SAFE-BANNER: managed by OpenSCAP safe remediation' etc/motd
# @oscap-safe: verify=grep -Fq 'OSCAP-SAFE-BANNER: managed by OpenSCAP safe remediation' etc/motd
# @oscap-safe: timeout=30
set -euo pipefail
motd="${OSCAP_SAFE_TARGET_ROOT:-.}/etc/motd"
mkdir -p "$(dirname "$motd")"
touch "$motd"
if ! grep -Fq 'OSCAP-SAFE-BANNER: managed by OpenSCAP safe remediation' "$motd"; then
    printf '\nOSCAP-SAFE-BANNER: managed by OpenSCAP safe remediation\n' >> "$motd"
fi
    
