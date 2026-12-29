#!/usr/bin/env bash
# Runs the VERA detection rule-pack's Semgrep unit tests and prints a precision
# summary. Rules live in semgrep/; fixtures live in tests/ (file stems match the
# rule files). `semgrep test` requires rules and fixtures co-located, so this
# assembles a throwaway temp dir, runs there, and cleans up.
#
# Usage:  ./run-tests.sh
# Override the semgrep binary with:  SEMGREP=/path/to/semgrep ./run-tests.sh
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SEMGREP="${SEMGREP:-$(command -v semgrep || echo "$HOME/.local/bin/semgrep")}"

if [ ! -x "$SEMGREP" ] && ! command -v "$SEMGREP" >/dev/null 2>&1; then
  echo "semgrep not found. Install it (pipx install semgrep) or set SEMGREP=/path/to/semgrep" >&2
  exit 127
fi

echo "== 1/2 validate rule syntax and metadata =="
"$SEMGREP" scan --config "$HERE/semgrep" --validate

echo
echo "== 2/2 precision test (vulnerable fixtures must fire; safe fixtures must not) =="
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
cp "$HERE"/semgrep/*.yml "$TMP"/
cp "$HERE"/tests/* "$TMP"/
"$SEMGREP" test "$TMP"

echo
echo "Done. To scan a real target repo:"
echo "  $SEMGREP --config $HERE/semgrep /path/to/target"
