#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# oscap_remediation_safety_lib.sh -- helper library for OpenSCAP XCCDF <fix>
# scripts executed by `oscap-safe-remediate`.
#
# The runner already provides per-rule pre-checks, snapshotting of the paths
# declared with "# @oscap-safe: snapshot=..." markers and automatic
# rollback.  Source this library from a fix script when the script needs to
# back up additional paths (for example files it creates or rewrites
# dynamically):
#
#   source "${OSCAP_REMEDIATION_LIB:-/usr/share/openscap/remediation/oscap_remediation_safety_lib.sh}"
#   oscap_safe_backup "$target_root/etc/app.conf"
#   oscap_safe_ensure_line "$target_root/etc/app.conf" "enabled=true"
#
# Every backup taken through oscap_safe_backup is recorded in the item's
# rollback manifest, so a later failure of the same rule restores it exactly
# (including paths that did not exist before the fix).

set -u

OSCAP_SAFE_LIB_VERSION="1.0.0"

_oscap_safe_log() {
	local level="$1"; shift
	printf 'oscap-safe[%s]: %s\n' "$level" "$*" >&2
}

oscap_safe_info() { _oscap_safe_log INFO "$@"; }
oscap_safe_warn() { _oscap_safe_log WARN "$@"; }
oscap_safe_error() { _oscap_safe_log ERROR "$@"; }

# Return the per-item state directory, creating a private fallback when the
# library is used outside of oscap-safe-remediate.
_oscap_safe_item_dir() {
	if [ -n "${OSCAP_SAFE_ITEM_DIR:-}" ] && [ -d "$OSCAP_SAFE_ITEM_DIR" ]; then
		printf '%s\n' "$OSCAP_SAFE_ITEM_DIR"
	else
		if [ -z "${_OSCAP_SAFE_FALLBACK_DIR:-}" ]; then
			_OSCAP_SAFE_FALLBACK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/oscap-safe-lib.XXXXXX")"
			trap 'rm -rf "${_OSCAP_SAFE_FALLBACK_DIR:-}"' EXIT
		fi
		printf '%s\n' "$_OSCAP_SAFE_FALLBACK_DIR"
	fi
}

# oscap_safe_backup PATH [PATH ...]
# Record a snapshot of each path in the item rollback manifest and copy the
# data into the item snapshot store.  Non-existent paths are recorded as
# "missing" so rollback removes whatever the fix created.
oscap_safe_backup() {
	local item_dir snap_dir store_dir manifest
	item_dir="$(_oscap_safe_item_dir)"
	snap_dir="$item_dir/snapshots"
	store_dir="$snap_dir/lib/store"
	manifest="$snap_dir/lib-manifest.tsv"
	mkdir -p "$store_dir"

	local path seq kind mode digest backup_rel link_target base
	for path in "$@"; do
		[ -n "$path" ] || continue
		seq=$(find "$store_dir" -maxdepth 1 -type f 2>/dev/null | wc -l)
		seq=$((seq + 1))
		base="$(basename "$path" 2>/dev/null)"
		[ -n "$base" ] || base="path"

		if [ ! -e "$path" ] && [ ! -L "$path" ]; then
			printf 'missing\t%s\t-\t-\t-\t-\n' "$path" >> "$manifest"
			oscap_safe_info "backup: recorded missing path $path"
			continue
		fi

		if [ -L "$path" ]; then
			link_target="$(readlink "$path")"
			printf 'symlink\t%s\t-\t-\t-\t%s\n' "$path" "$link_target" >> "$manifest"
			oscap_safe_info "backup: symlink $path -> $link_target"
			continue
		fi

		if [ -d "$path" ]; then
			# Directories are snapshotted recursively as a copy; the runner's
			# TSV manifest restores the whole tree on rollback.
			backup_rel="snapshots/lib/store/$(printf '%03d' "$seq")_dir"
			cp -a "$path" "$item_dir/$backup_rel"
			mode="$(stat -c '%a' "$path" 2>/dev/null || printf '755')"
			digest="$(find "$path" -type f -print0 2>/dev/null | sort -z | xargs -0 sha256sum 2>/dev/null | sha256sum | cut -d' ' -f1)"
			printf 'dir\t%s\t%s\t%s\t%s\t-\n' "$path" "$mode" "$digest" "$backup_rel" >> "$manifest"
			oscap_safe_info "backup: directory $path"
			continue
		fi

		backup_rel="snapshots/lib/store/$(printf '%03d' "$seq")_${base}"
		cp -a -- "$path" "$item_dir/$backup_rel"
		mode="$(stat -c '%a' "$path" 2>/dev/null || printf '644')"
		digest="$(sha256sum "$path" 2>/dev/null | cut -d' ' -f1)"
		printf 'file\t%s\t%s\t%s\t%s\t-\n' \
			"$path" "$mode" "$digest" "$backup_rel" >> "$manifest"
		oscap_safe_info "backup: file $path (sha256=${digest:0:12})"
	done
	return 0
}

# oscap_safe_restore [MANIFEST]
# Restore snapshots recorded by oscap_safe_backup in reverse order.  This is
# mainly useful when a fix script wants to roll itself back; the runner performs
# the same restore automatically when a rule fails verification.
oscap_safe_restore() {
	local item_dir manifest
	item_dir="$(_oscap_safe_item_dir)"
	manifest="${1:-$item_dir/snapshots/lib-manifest.tsv}"
	[ -f "$manifest" ] || { oscap_safe_warn "no manifest at $manifest"; return 0; }

	local tmp_line kind path mode digest backup_rel link_target backup_abs
	while IFS=$'\t' read -r kind path mode digest backup_rel link_target; do
		case "$kind" in
			missing)
				rm -rf -- "$path" 2>/dev/null || rm -f -- "$path" 2>/dev/null || true
				;;
			symlink)
				rm -f -- "$path"
				mkdir -p "$(dirname "$path")"
				ln -s "$link_target" "$path"
				;;
			file)
				backup_abs="$item_dir/$backup_rel"
				mkdir -p "$(dirname "$path")"
				cp -a -- "$backup_abs" "$path"
				[ "$mode" != "-" ] && chmod "$mode" "$path" 2>/dev/null || true
				;;
			dir)
				backup_abs="$item_dir/$backup_rel"
				rm -rf -- "$path"
				mkdir -p "$(dirname "$path")"
				cp -a -- "$backup_abs" "$path"
				;;
		esac
	done < <(tac "$manifest")
}

# oscap_safe_precheck COMMAND...
# Run a compliance probe; returns 0 when the probe succeeds (already fixed).
oscap_safe_precheck() {
	"$@"
}

# oscap_safe_ensure_line FILE LINE [GREP_PATTERN]
# Append LINE to FILE only when no line matching GREP_PATTERN (default: exact
# fixed-string LINE) exists.  Makes line-oriented fixes idempotent.
oscap_safe_ensure_line() {
	local file="$1"; shift
	local line="$1"; shift
	local pattern="${1:-}"
	[ -n "$file" ] || { oscap_safe_error "ensure_line: missing file"; return 1; }
	mkdir -p "$(dirname "$file")"
	touch "$file"
	if [ -n "$pattern" ]; then
		grep -Eq -- "$pattern" "$file" || printf '%s\n' "$line" >> "$file"
	else
		grep -Fqx -- "$line" "$file" || printf '%s\n' "$line" >> "$file"
	fi
}

# oscap_safe_set_key_value FILE KEY VALUE [SEPARATOR]
# Idempotently set a KEY SEP VALUE line (default separator "="), updating an
# existing matching line in place or appending a new one.
oscap_safe_set_key_value() {
	local file="$1" key="$2" value="$3" sep="${4:-=}"
	[ -n "$file" ] || { oscap_safe_error "set_key_value: missing file"; return 1; }
	mkdir -p "$(dirname "$file")"
	touch "$file"
	local escaped_key
	escaped_key="$(printf '%s' "$key" | sed -E 's/[.[\*^$()+?{|]/\\&/g')"
	if grep -Eq "^[[:space:]]*${escaped_key}[[:space:]]*${sep}" "$file"; then
		sed -i -E "s|^([[:space:]]*${escaped_key}[[:space:]]*${sep}[[:space:]]*).*|\1${value}|" "$file"
	else
		printf '%s%s%s\n' "$key" "$sep" "$value" >> "$file"
	fi
}

# Resolve a path inside the configured target root (defaults to /).
oscap_safe_target_path() {
	local p="$1"
	local root="${OSCAP_SAFE_TARGET_ROOT:-/}"
	case "$p" in
		/*) printf '%s%s\n' "${root%/}" "$p" ;;
		*)  printf '%s/%s\n' "${root%/}" "$p" ;;
	esac
}

# When sourced interactively (not by a fix script) there is nothing to do.
return 0 2>/dev/null || true
