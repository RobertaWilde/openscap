# @oscap-safe: snapshot_dir=etc/dir-probe
# @oscap-safe: timeout=30
set -euo pipefail
probe="${OSCAP_SAFE_TARGET_ROOT:-.}/etc/dir-probe"
echo 'data-modified' > "$probe/data.txt"
echo 'new-file' > "$probe/added.txt"
echo "rule_dir_snapshot: simulated failure after directory mutation" >&2
exit 1
    
