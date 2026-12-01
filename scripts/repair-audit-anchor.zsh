#!/bin/zsh
# Owner-run, manual repair of an audit anchor that is one event behind the database.
# Usage: scripts/repair-audit-anchor.zsh   (from Terminal on this Mac; it asks for confirmation)
# Stops the service, backs up the full state to a new directory, runs the checked repair and starts the service.
# It never restores the backup by itself: a restore would discard audit records written after the repair.
set -euo pipefail
source "${0:A:h}/deployment-state.zsh"

REPO="${0:A:h:h}"
STATE="$HOME/Library/Application Support/MacOperator"
DOMAIN="gui/$(id -u)"
NODE="${MOP_NODE:-/opt/homebrew/opt/node@24/bin/node}"
CLI="$REPO/packages/auth/dist/personal-service.js"
REPAIR="${0:A:h}/repair-audit-anchor.mjs"
SETTLE="${MOP_SETTLE_SECONDS:-20}"
BACKUP="$HOME/Library/Application Support/MacOperator-backups/audit-anchor-$(date +%Y%m%d-%H%M%S)"

die() { print -u2 -- "$1"; exit "${2:-2}"; }
loaded() { launchctl print "$DOMAIN/$LABEL" >/dev/null 2>&1; }
service_pid() { launchctl print "$DOMAIN/$LABEL" 2>/dev/null | awk '$1 == "pid" { print $3; exit }'; }

stop_service() {
  loaded || return 0
  launchctl bootout "$DOMAIN/$LABEL" || true
  local i
  for i in {1..30}; do
    loaded || return 0
    sleep 1
  done
  return 1
}

start_service() {
  local i
  for i in {1..5}; do
    loaded && return 0
    launchctl bootstrap "$DOMAIN" "$PLIST" && return 0
    sleep 2
  done
  return 1
}

# The same process must still be running after the settle time; a crash loop gets a new pid.
stays_up() {
  sleep 3
  local first="$(service_pid)"
  [[ -n "$first" ]] || return 1
  sleep "$SETTLE"
  [[ "$(service_pid)" == "$first" ]]
}

[[ -t 0 ]] || die "run this from an interactive Terminal"
[[ -f "$CLI" ]] || die "built service not found at $CLI; run npm run build"
[[ -x "$NODE" ]] || die "node not found at $NODE"
AGENTS=(${(f)"$(grep -lF -- "$CLI" "$HOME"/Library/LaunchAgents/*.plist(N) /dev/null || true)"})
[[ ${#AGENTS} == 1 ]] || die "expected exactly one LaunchAgent that runs $CLI, found ${#AGENTS}"
PLIST="${AGENTS[1]}"
LABEL="${PLIST:t:r}"
[[ -f "$STATE/personal/broker.sqlite" ]] || die "state not found at $STATE"
FREE_KB="$(df -k "$STATE" | awk 'NR == 2 { print $4 }')"
(( FREE_KB > 1048576 )) || die "less than 1 GB free; free disk space first" 3

CHECK="$("$NODE" --no-warnings "$REPAIR" "$STATE/personal")" || die "check refused; nothing changed" 3
print -- "$CHECK"
[[ "$CHECK" == REPAIRABLE:* ]] || exit 0
print -- "This moves the audit tamper-evidence anchor forward by the one event shown above."
read -r "ANSWER?Type yes to continue: "
[[ "$ANSWER" == yes ]] || die "cancelled; nothing changed" 1

STOPPED=0
cleanup() {
  local rc=$?
  trap - EXIT INT TERM
  if [[ "$STOPPED" == 1 ]]; then
    start_service || print -u2 -- "service did not start. Run: launchctl bootstrap $DOMAIN $PLIST"
  fi
  exit $rc
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

print -- "1/4 stop service"
STOPPED=1
stop_service || die "service did not stop" 4
print -- "2/4 back up state to $BACKUP/state"
mkdir -p -m 700 "${BACKUP:h}" "$BACKUP"
backup_protected_state "$STATE" "$BACKUP"
print -- "3/4 re-check and repair the anchor"
"$NODE" --no-warnings "$REPAIR" "$STATE/personal" --apply || die "repair refused or failed; backup: $BACKUP/state" 5
print -- "4/4 start service and check it stays up"
start_service || die "service did not start; backup: $BACKUP/state" 6
STOPPED=0
stays_up || die "anchor repaired but the service did not stay up; see ~/Library/Logs/MacOperator/service.log. Backup: $BACKUP/state" 7
trap - EXIT INT TERM
print -- "OK: anchor repaired and service is running. Backup: $BACKUP/state"
