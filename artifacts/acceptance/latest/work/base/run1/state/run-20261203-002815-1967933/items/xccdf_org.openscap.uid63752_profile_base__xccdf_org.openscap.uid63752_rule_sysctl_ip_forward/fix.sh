# @oscap-safe: snapshot=etc/oscap-safe/sysctl.conf
# @oscap-safe: precheck=grep -Eq '^[[:space:]]*net\.ipv4\.ip_forward[[:space:]]*=[[:space:]]*1([[:space:]]|$)' etc/oscap-safe/sysctl.conf
# @oscap-safe: verify=grep -Eq '^[[:space:]]*net\.ipv4\.ip_forward[[:space:]]*=[[:space:]]*1([[:space:]]|$)' etc/oscap-safe/sysctl.conf
# @oscap-safe: timeout=30
set -euo pipefail
conf="${OSCAP_SAFE_TARGET_ROOT:-.}/etc/oscap-safe/sysctl.conf"
mkdir -p "$(dirname "$conf")"
if grep -Eq '^[[:space:]]*net\.ipv4\.ip_forward[[:space:]]*=' "$conf"; then
    sed -i -E 's|^([[:space:]]*net\.ipv4\.ip_forward[[:space:]]*=)[[:space:]]*.*|\1 1|' "$conf"
else
    printf 'net.ipv4.ip_forward = 1\n' >> "$conf"
fi
    
