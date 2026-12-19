#!/usr/bin/env bash
# Checks the lockfiles of the workspace and of the fuzz targets against the RustSec advisory
# database (whatever deny.toml makes an error: vulnerabilities, yanked crates, ...) and updates
# each affected crate within the version requirements of the manifests. Used daily by the
# advisories workflow; runs locally the same way:
#
#   tools/advisory-update.sh [report file]
#
# Each affected crate is updated with `cargo update --recursive`, which also updates the crate's
# own dependencies: a fixed release often needs a newer one of them (url 2.5.9 needs
# form_urlencoded 1.2.3), which a plain `cargo update -p` keeps locked, so nothing changes.
#
# Writes a Markdown report of the findings and the lockfile changes (default: stdout); its
# first line names the affected crates. Needs cargo-deny and jq.
# Exit status: 0 = no finding; 10 = every finding is fixed in the lockfiles (not committed);
# 11 = findings remain (they need a new major version, a replacement or a documented exception
# in deny.toml); anything else = the check itself failed.
set -euo pipefail

cd "$(dirname "$0")/.."
if [ $# -gt 0 ]; then exec > "$1"; fi   # the report is the only output on stdout
manifests=(Cargo.toml fuzz/Cargo.toml)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# The error-level findings for one manifest, as JSON lines in file $2.
findings() {
  local status=0
  # cargo-deny reads yanked versions from the local copy of the registry index and does not
  # refresh it; a resolver run without writing the lockfile does.
  cargo update --dry-run --quiet --manifest-path "$1"
  cargo deny --format json --all-features --manifest-path "$1" check advisories \
    2> "$2.raw" || status=$?
  jq -c 'select(.type == "diagnostic" and .fields.severity == "error")' "$2.raw" > "$2"
  if [ "$status" -ne 0 ] && [ ! -s "$2" ]; then
    cat "$2.raw" >&2
    echo "cargo deny failed on $1 without a finding" >&2
    exit 2
  fi
}

# One Markdown list item per finding in file $2 of lockfile $1.
list() {
  jq -r --arg lock "$1" '.fields as $f | $f.graphs[]?.Krate |
    "- `\(.name) \(.version)` in `\($lock)`: " +
    (if $f.advisory then "[\($f.advisory.id)](https://rustsec.org/advisories/\($f.advisory.id)) "
     else "" end) + $f.message' "$2"
}

# Runs `findings` for every manifest with file suffix $1; prints the findings as a list and
# returns 1 when there is any.
check_all() {
  local m f found=0
  for m in "${manifests[@]}"; do
    f="$work/${m//\//_}.$1"
    findings "$m" "$f"
    if [ -s "$f" ]; then
      found=1
      list "${m%Cargo.toml}Cargo.lock" "$f"
    fi
  done
  return "$found"
}

if check_all before > "$work/before.md"; then
  echo "No advisory affects the locked dependencies."
  exit 0
fi

: > "$work/updates.md"
for m in "${manifests[@]}"; do
  f="$work/${m//\//_}.before"
  [ -s "$f" ] || continue
  for spec in $(jq -r '.fields.graphs[]?.Krate | "\(.name)@\(.version)"' "$f" | sort -u); do
    # An earlier recursive update may have updated this crate already.
    cargo pkgid --manifest-path "$m" "$spec" > /dev/null 2>&1 || continue
    cargo update --recursive --manifest-path "$m" -p "$spec" 2>&1 | tee "$work/update.log" >&2
    sed -nE "s#^ +(Updating|Adding|Removing) ([^ ]+ v.*)#- \`${m%Cargo.toml}Cargo.lock\`: \1 \2#p" \
      "$work/update.log" >> "$work/updates.md"
  done
done

status=10
check_all after > "$work/after.md" || status=11

crates=$(jq -r '.fields.graphs[]?.Krate.name' "$work"/*.before | sort -u | paste -sd, - | sed 's/,/, /g')
echo "Affected crates: $crates"
echo
echo "### Findings"
echo
cat "$work/before.md"
echo
echo "### Lockfile changes"
echo
if [ -s "$work/updates.md" ]; then cat "$work/updates.md"; else echo "None."; fi
if [ "$status" -eq 11 ]; then
  echo
  echo "### Not fixed by a compatible update"
  echo
  cat "$work/after.md"
fi
exit "$status"
