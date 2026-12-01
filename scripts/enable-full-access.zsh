#!/bin/zsh
# Owner-run, manual enablement of persistent desktop computer use on the LaunchAgent-managed personal service.
# Usage: scripts/enable-full-access.zsh   (from Terminal on this Mac; it asks for confirmation)
# Refuses while Jobs are queued/running, stops the service, backs up the full state to a new directory, runs the
# offline `computer-use` opt-in and starts the service again. If the opt-in fails or the service does not stay up,
# the backup is restored. It grants no root privilege and does not change protected-field or sensitive-submit rules.
set -euo pipefail
source "${0:A:h}/deployment-state.zsh"

REPO="${0:A:h:h}"
STATE="$HOME/Library/Application Support/MacOperator"
DOMAIN="gui/$(id -u)"
NODE="${MOP_NODE:-/opt/homebrew/opt/node@24/bin/node}"
CLI="$REPO/packages/auth/dist/personal-service.js"
SETTLE="${MOP_SETTLE_SECONDS:-20}"
STAMP="$(date +%Y%m%d-%H%M%S)"
BACKUP="$HOME/Library/Application Support/MacOperator-backups/full-access-$STAMP"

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
# The service is the one LaunchAgent that runs this checkout; its file name is its label.
AGENTS=(${(f)"$(grep -lF -- "$CLI" "$HOME"/Library/LaunchAgents/*.plist(N) /dev/null || true)"})
[[ ${#AGENTS} == 1 ]] || die "expected exactly one LaunchAgent that runs $CLI, found ${#AGENTS}"
PLIST="${AGENTS[1]}"
LABEL="${PLIST:t:r}"
[[ -f "$STATE/personal/broker.sqlite" ]] || die "state not found at $STATE"
REV="$(git -C "$REPO" rev-parse --short=7 HEAD)"

JOBS="$("$NODE" --no-warnings -e 'const {DatabaseSync}=require("node:sqlite"); const d=new DatabaseSync(process.argv[1],{readOnly:true}); console.log(d.prepare("SELECT COUNT(*) AS n FROM jobs WHERE state IN (?, ?)").get("queued","running").n)' "$STATE/personal/broker.sqlite")"
[[ "$JOBS" == 0 ]] || die "$JOBS active jobs; retry later" 3

print -- "This lets connected AI clients open, click, type and view the screen in ordinary apps until you revoke it."
print -- "Connected sessions drop while the service restarts. Release $REV from $REPO"
read -r "ANSWER?Type yes to continue: "
[[ "$ANSWER" == yes ]] || die "cancelled; nothing changed" 1

STOPPED=0
BACKUP_COMPLETE=0
RESTORE=0
cleanup() {
  local rc=$?
  trap - EXIT INT TERM
  if [[ "$STOPPED" == 1 ]]; then
    if [[ "$RESTORE" == 1 && "$BACKUP_COMPLETE" == 1 ]]; then
      if ! stop_service; then
        print -u2 -- "service could not be stopped; state was not replaced. Backup: $BACKUP/state"
        exit $rc
      fi
      if ! restore_protected_state "$STATE" "$BACKUP" "$STAMP"; then
        print -u2 -- "restore failed; service remains stopped. Backup: $BACKUP/state"
        exit $rc
      fi
      print -u2 -- "previous state restored from $BACKUP/state"
    fi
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
BACKUP_COMPLETE=1
print -- "3/4 enable desktop computer use"
RESTORE=1
"$NODE" "$CLI" computer-use "$STATE" "$REV" --enable --until-revoked
print -- "4/4 start service and check it stays up"
start_service || die "service did not start" 5
stays_up || die "service did not stay up; see ~/Library/Logs/MacOperator/service.log" 6
RESTORE=0
STOPPED=0
trap - EXIT INT TERM
print -- "OK: desktop computer use is enabled. Revoke it at the /approval/access page. Backup: $BACKUP/state"
