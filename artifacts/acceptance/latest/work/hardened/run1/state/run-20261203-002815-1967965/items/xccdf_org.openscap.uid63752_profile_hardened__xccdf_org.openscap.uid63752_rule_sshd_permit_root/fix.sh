# @oscap-safe: snapshot=etc/oscap-safe/sshd_config
# @oscap-safe: precheck=grep -Eq '^[[:space:]]*PermitRootLogin[[:space:]]+no([[:space:]]|$)' etc/oscap-safe/sshd_config
# @oscap-safe: verify=grep -Eq '^[[:space:]]*PermitRootLogin[[:space:]]+no([[:space:]]|$)' etc/oscap-safe/sshd_config
# @oscap-safe: timeout=30
set -euo pipefail
conf="${OSCAP_SAFE_TARGET_ROOT:-.}/etc/oscap-safe/sshd_config"
mkdir -p "$(dirname "$conf")"
if grep -Eq '^[[:space:]]*PermitRootLogin[[:space:]]+' "$conf"; then
    sed -i -E 's|^([[:space:]]*PermitRootLogin[[:space:]]+).*|\1no|' "$conf"
else
    printf 'PermitRootLogin no\n' >> "$conf"
fi
    
