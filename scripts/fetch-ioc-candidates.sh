#!/usr/bin/env bash
# fetch-ioc-candidates.sh — STANDING IOC candidate-feed routine (candidates-only).
#
# ADJUDICATION FENCE (non-negotiable doctrine):
#   This script emits CANDIDATE files only, under testdata/candidates/.
#   Nothing here ships to an active bundle. Every emitted indicator awaits
#   founder adjudication per the house blind-grading protocol before any
#   promotion. Unknown ≠ malicious; unverifiable ≠ malicious.
#
# Usage:
#   scripts/fetch-ioc-candidates.sh [--dry-run]
#
# Behavior:
#   - Fetches each configured feed (HTTPS) into the feed-cache staging dir.
#   - Dedupes against the adjudicated CSVs in this repo and the live bundle.
#   - Emits ONLY new, unseen indicators as candidate CSVs named
#     indicators-<source>-<date>.csv in testdata/candidates/.
#   - Fail closed: any fetch failure exits nonzero and writes no partial
#     candidate files.
#   - --dry-run fetches and reports counts without writing candidates.
set -euo pipefail

FEEDS=(
  "threatdefence-agentic|https://raw.githubusercontent.com/ThreatDefence/agentic-attack-detections/main/iocs/indicators.csv"
)

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CACHE_DIR="${REPO_ROOT}/../../.workingdirectory/feed-cache"
CAND_DIR="${REPO_ROOT}/internal/ioc/testdata/candidates"
TODAY="$(date +%F)"
USER_AGENT="aegisgate-scanner-ioc-candidates/1.0"

if [[ "${1:-}" == "--help" ]]; then
  sed -n '2,20p' "${BASH_SOURCE[0]}"; exit 0
fi
DRY_RUN=0
if [[ "${1:-}" == "--dry-run" ]]; then DRY_RUN=1; fi

mkdir -p "${CACHE_DIR}"

# Build the dedupe key set from all adjudicated CSVs in the repo + cache.
declare -A SEEN=()
# RFC4180-escape one CSV field: wrap in quotes, double embedded quotes.
esc() {
  local v="${1}"
  v="${v//\"/\"\"}"
  # also strip stray CR that breaks line framing
  v="${v//$'\r'/}"
  printf '"%s"' "$v"
}
dedupe_key() { # type,value lowercased — the identity of an indicator
  printf '%s,%s' "$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')" \
                  "$(printf '%s' "$2" | tr '[:upper:]' '[:lower:]')"
}
while IFS=, read -r t v; do
  [[ -n "${t}" && -n "${v}" ]] && SEEN["$(dedupe_key "$t" "$v")"]=1
done < <(awk -F, 'NR>1 && $1!="" && $2!="" {print $1","$2}' \
  "${REPO_ROOT}"/internal/ioc/testdata/*.csv 2>/dev/null || true)
LIVE_BUNDLE="${REPO_ROOT}/../../.workingdirectory/feed-cache/indicators-live.csv"
if [[ -f "${LIVE_BUNDLE}" ]]; then
  while IFS=, read -r t v; do
    [[ -n "${t}" && -n "${v}" ]] && SEEN["$(dedupe_key "$t" "$v")"]=1
  done < <(awk -F, 'NR>1 && $1!="" && $2!="" {print $1","$2}' "${LIVE_BUNDLE}")
fi

STATUS=0
for entry in "${FEEDS[@]}"; do
  name="${entry%%|*}"
  url="${entry#*|}"
  out="${CACHE_DIR}/${name}-${TODAY}.csv"
  echo ">> fetching ${name}: ${url}"
  if ! curl -fsSL --max-time 90 -A "${USER_AGENT}" -o "${out}.tmp" "${url}"; then
    echo "FAIL: fetch failed for ${name}; no candidates will be written for it" >&2
    rm -f "${out}.tmp"
    STATUS=1
    continue
  fi
  mv "${out}.tmp" "${out}"
  rows=0; new=0
  [[ -n "${CAND_DIR}" ]] && mkdir -p "${CAND_DIR}"
  cand_file="${CAND_DIR}/indicators-${name}-${TODAY}.csv"
  : > "${cand_file}.staging"
  echo "type,value,confidence,context,actor,source,source_url,reported,review_by,framework" >> "${cand_file}.staging"
  while IFS=, read -r t v conf ctx actor src surl rep review fw; do
    rows=$((rows+1))
    [[ "${t}" == "type" || -z "${t}" || -z "${v}" ]] && continue
    key="$(dedupe_key "$t" "$v")"
    if [[ -n "${SEEN[${key}]:-}" ]]; then continue; fi
    SEEN["${key}"]=1
    new=$((new+1))
    printf '%s,%s,%s,%s,%s,%s,%s,%s,,%s\n' \
      "$(esc "$t")" "$(esc "$v")" "$(esc "$conf")" "$(esc "$ctx (candidate from $name feed, fetched $TODAY)")" "$(esc "${actor:-unknown}")" \
      "$(esc "$name feed ($url)")" "$(esc "${surl:-}")" "$(esc "${rep:-}")" "$(esc "${fw:-}")" >> "${cand_file}.staging"
  done < "${out}"
  if [[ ${new} -eq 0 ]]; then
    rm -f "${cand_file}.staging"
    echo ">> ${name}: ${rows} rows, 0 new (all previously adjudicated or seen)"
  elif [[ ${DRY_RUN} -eq 1 ]]; then
    rm -f "${cand_file}.staging"
    echo ">> ${name} (dry-run): ${rows} rows, ${new} NEW candidates would be written"
  else
    mv "${cand_file}.staging" "${cand_file}"
    echo ">> ${name}: ${rows} rows, ${new} new -> ${cand_file} (pending founder adjudication)"
  fi
done
exit "${STATUS}"
