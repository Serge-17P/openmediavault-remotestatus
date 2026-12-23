#!/usr/bin/env bash
# Check the syntax of the shell scripts and run the probe locally.
set -eu
cd "$(dirname "$0")/.."
base=usr/share/openmediavault

for file in "$base"/remotestatus/* "$base"/confdb/create.d/*.sh \
  debian/*.postinst debian/*.prerm debian/*.postrm "$@"; do
  dash -n "$file"
  bash -n "$file"
  echo "ok $file"
done

if grep -rlP --exclude-dir=.git --exclude-dir=dist '\r|^\xEF\xBB\xBF' .; then
  echo "The files above contain CRLF line endings or a BOM." >&2
  exit 1
fi

# The probe is embedded in command="..." and is written to a single line.
probe="$base/remotestatus/probe.sh"
[ "$(wc -l < "$probe")" -eq 1 ]
if grep -q '["\\]' "$probe"; then
  echo "The probe must not contain double quotes or backslashes." >&2
  exit 1
fi
SSH_ORIGINAL_COMMAND=x dash "$probe" > "${TMPDIR:-/tmp}/probe.out" || true
grep -q '^OMV-REMOTESTATUS 1$' "${TMPDIR:-/tmp}/probe.out"
grep -q '^R forced$' "${TMPDIR:-/tmp}/probe.out"
grep -q '^E$' "${TMPDIR:-/tmp}/probe.out"
cat "${TMPDIR:-/tmp}/probe.out"
rm -f "${TMPDIR:-/tmp}/probe.out"
