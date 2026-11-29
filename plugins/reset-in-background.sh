#!/bin/sh
set -u

REASON="${1:-manual}"
SESSION="${2:-unknown}"

STATE_DIR="$HOME/.local/state/opencode"
LOG_FILE="$HOME/.local/share/opencode/log/privacy-shield.log"
LOCK_DIR="/tmp/opencode-reset.lock.d"
MARKER="$STATE_DIR/reset-in-progress.json"
RESULT="$STATE_DIR/reset-result.json"
PROXY_BIN="$HOME/.local/bin/opencode-proxy"

mkdir -p "$STATE_DIR" "$(dirname "$LOG_FILE")" 2>/dev/null || true

if ! mkdir "$LOCK_DIR" 2>/dev/null; then
  printf '[%s] [reset-bg] lock active; skipping duplicate reset (reason=%s session=%s)\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$REASON" "$SESSION" >> "$LOG_FILE"
  exit 0
fi

NOW_MS=$(($(date +%s) * 1000))
printf '{"startedAt":%s,"reason":"%s","sessionID":"%s"}\n' "$NOW_MS" "$REASON" "$SESSION" > "$MARKER"

STATUS=1
cleanup() {
  END_MS=$(($(date +%s) * 1000))
  OK_VAL="false"
  if [ "$STATUS" -eq 0 ]; then
    OK_VAL="true"
  fi
  TMP_RESULT="$RESULT.tmp.$$"
  printf '{"ok":%s,"finishedAt":%s,"reason":"%s","sessionID":"%s"}\n' \
    "$OK_VAL" "$END_MS" "$REASON" "$SESSION" > "$TMP_RESULT" 2>/dev/null || true
  mv "$TMP_RESULT" "$RESULT" 2>/dev/null || true
  rm -f "$MARKER" 2>/dev/null || true
  rmdir "$LOCK_DIR" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

printf '[%s] [reset-bg] starting opencode-proxy reset (reason=%s session=%s)\n' \
  "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$REASON" "$SESSION" >> "$LOG_FILE"

if "$PROXY_BIN" reset >> "$LOG_FILE" 2>&1; then
  STATUS=0
  printf '[%s] [reset-bg] opencode-proxy reset succeeded (session=%s)\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$SESSION" >> "$LOG_FILE"
else
  STATUS=$?
  printf '[%s] [reset-bg] opencode-proxy reset failed with status %s (session=%s)\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$STATUS" "$SESSION" >> "$LOG_FILE"
fi

exit "$STATUS"
