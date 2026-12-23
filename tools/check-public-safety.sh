#!/bin/sh
# Public-safety net for the fleetvuln repository.
#
# fleetvuln is public *software*; the data it processes is not.  This check refuses
# commits that would publish data about a real deployment: inventories, host names,
# addresses, which vulnerabilities affect which real machines, organisation or people
# names.  It is a net, not a guarantee -- always read the diff yourself.
#
# Usage:
#   tools/check-public-safety.sh            # scan all tracked files (CI)
#   tools/check-public-safety.sh --staged   # scan the staged changes (pre-commit hook)
#   tools/check-public-safety.sh --msg FILE # scan a commit message (commit-msg hook)
#   tools/check-public-safety.sh --text FILE  # scan any text, e.g. an issue body before posting
#
# Private deny-list (never committed): one extended regex per line, '#' comments allowed.
# Put real host names, domains, organisation/client names, people, site/country labels there.
#   ${FLEETVULN_DENYLIST:-$HOME/.config/fleetvuln/public-denylist}
# The local host name and machine-id are always denied.
#
# Install the hooks:  tools/check-public-safety.sh --install-hooks
set -u
cd "$(git rev-parse --show-toplevel)" || exit 2
DENY="${FLEETVULN_DENYLIST:-$HOME/.config/fleetvuln/public-denylist}"
mode="${1:-all}"
fail=0
tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM

report() { echo "public-safety: $1" >&2; fail=1; }

case "$mode" in
  --install-hooks)
    hd=$(git rev-parse --git-path hooks)
    printf '#!/bin/sh\nexec tools/check-public-safety.sh --staged\n' > "$hd/pre-commit"
    printf '#!/bin/sh\nexec tools/check-public-safety.sh --msg "$1"\n' > "$hd/commit-msg"
    chmod +x "$hd/pre-commit" "$hd/commit-msg"
    echo "hooks installed in $hd"; exit 0 ;;
  --staged)
    git diff --cached --name-only --diff-filter=ACMR > "$tmp/files"
    git diff --cached -U0 --diff-filter=ACMR | grep '^+' | grep -v '^+++' > "$tmp/text" || true ;;
  --msg|--text)
    : > "$tmp/files"; grep -v '^#' "$2" > "$tmp/text" || true ;;
  all|--all)
    git ls-files > "$tmp/files"
    # shellcheck disable=SC2046
    git ls-files -z | xargs -0 cat 2>/dev/null > "$tmp/text"
    git log --format='%an %ae%n%B' >> "$tmp/text" ;;
  *) echo "unknown mode $mode" >&2; exit 2 ;;
esac

# 1. files that must never be committed: databases, exports, collected inventories, keys
grep -E '\.(db|db-wal|db-shm|sqlite3?|pem|key|p12)$|(^|/)(inventory|inventories|exports?|real|private)/|\.inv(\.txt)?$|fleetvuln-export' \
  "$tmp/files" | grep -v '^tests/' > "$tmp/bad" && report "forbidden file type/location: $(tr '\n' ' ' < "$tmp/bad")"

# (Public CVE/advisory ids are fine on their own; what is sensitive is linking them to a real host,
#  which the host/address/deny-list checks below are for.)

# 3. IPv4 addresses outside loopback / unspecified / RFC 5737 documentation ranges; and the cloud metadata service's
#    address, a public constant of every cloud, not a deployment's (owner, 2026-12-23)
grep -o -E '(^|[^0-9.])([0-9]{1,3}\.){3}[0-9]{1,3}([^0-9.]|$)' "$tmp/text" | grep -o -E '([0-9]{1,3}\.){3}[0-9]{1,3}' \
  | grep -v -E '^(127\.|0\.0\.0\.0$|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|169\.254\.169\.254$)' | sort -u > "$tmp/bad" && [ -s "$tmp/bad" ] && \
  report "IPv4 outside RFC 5737 (use 192.0.2.0/24 etc.): $(tr '\n' ' ' < "$tmp/bad")"

# 4. e-mail addresses other than noreply / example domains
grep -o -E '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}' "$tmp/text" \
  | grep -v -E '@((.+\.)?example\.(com|org|net|internal)|users\.noreply\.github\.com|anthropic\.com)$|^noreply@|^git@github\.com$' \
  | sort -u > "$tmp/bad" && [ -s "$tmp/bad" ] && report "e-mail addresses: $(tr '\n' ' ' < "$tmp/bad")"

# 5. private deny-list + this machine's identity
{
  [ -r "$DENY" ] && grep -v -E '^[[:space:]]*(#|$)' "$DENY"
  h=$(hostname 2>/dev/null) && [ -n "$h" ] && printf '%s\n' "$h"
  [ -r /etc/machine-id ] && cut -c1-12 /etc/machine-id
} > "$tmp/deny" 2>/dev/null
if [ -s "$tmp/deny" ]; then
  # never echo the matched private term back into CI logs
  grep -i -E -q -f "$tmp/deny" "$tmp/text" "$tmp/files" 2>/dev/null; rc=$?
  if [ $rc -eq 0 ]; then
    n=$(cat "$tmp/text" "$tmp/files" | grep -i -E -c -f "$tmp/deny")
    report "$n line(s) match the private deny-list (terms not shown); run: grep -inEf $DENY <files>"
  elif [ $rc -ne 1 ]; then
    # fail closed: a broken pattern must not silently disable the check
    report "private deny-list could not be applied (invalid regex?); check: grep -E -f $DENY /dev/null"
  fi
fi
[ -r "$DENY" ] || [ -n "${CI:-}" ] || echo "public-safety: note: no private deny-list at $DENY" >&2

[ $fail -eq 0 ] && echo "public-safety: ok ($mode)"
exit $fail
