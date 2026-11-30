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
  # Recover a lock left behind by a killed wrapper (older than 5 minutes).
  if [ -d "$LOCK_DIR" ] && [ -n "$(find "$LOCK_DIR" -maxdepth 0 -mmin +5 2>/dev/null)" ]; then
    rmdir "$LOCK_DIR" 2>/dev/null || true
  fi
  if ! mkdir "$LOCK_DIR" 2>/dev/null; then
    printf '[%s] [reset-bg] lock active; skipping duplicate reset (reason=%s session=%s)\n' \
      "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$REASON" "$SESSION" >> "$LOG_FILE"
    exit 0
  fi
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

  # The reset restarts the service, so this detached wrapper resumes the thread
  # afterwards; the plugin watchdog is the fallback if the POST cannot be made.
  # The in-progress marker stays until cleanup, which keeps the watchdog from
  # racing this POST.
  if [ "$SESSION" != "unknown" ] && [ -f "$HOME/.local/state/opencode/service.json" ]; then
    SERVICE_JSON="$HOME/.local/state/opencode/service.json"
    URL=$(sed -n 's/.*"url":"\([^"]*\)".*/\1/p' "$SERVICE_JSON")
    PW=$(sed -n 's/.*"password":"\([^"]*\)".*/\1/p' "$SERVICE_JSON")
    PORT=$(printf '%s' "$URL" | sed -E 's#.*:([0-9]+)$#\1#')
    BASE="http://127.0.0.1:$PORT"

    CODE=000
    i=0
    while [ "$i" -lt 60 ]; do
      CODE=$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' --max-time 2 \
        -u "opencode:$PW" "$BASE/api/info" 2>/dev/null)
      [ "$CODE" = "200" ] && break
      sleep 1
      i=$((i + 1))
    done

    if [ "$CODE" = "200" ]; then
      # Give OpenCode's own restart recovery a moment to resume sessions that
      # were running when the service went down; resuming on top of that is the
      # duplicate continuation this wrapper is supposed to avoid.
      sleep 3
      RESUME_TEXT="Continue where you left off. The previous turn did not finish — re-check the current state before re-running anything, and do not repeat work that already landed."
      BODY="{\"text\":\"$RESUME_TEXT\",\"resume\":true}"
      RESP_FILE="/tmp/opencode-resume-response.$$"
      DB="$HOME/.local/share/opencode/opencode.db"
      RECENT=0
      IN_WINDOW=0
      BUSY=0
      if [ -f "$DB" ]; then
        BUSY=$(sqlite3 "$DB" "SELECT CASE WHEN COALESCE(time_busy,0) > COALESCE(time_idle,0) THEN 1 ELSE 0 END FROM session_v2 WHERE id='$SESSION';" 2>/dev/null || echo 0)
        # Count OpenCode's own "Continue from where you left off" restart notice
        # as a resume too, otherwise the core and this wrapper both continue the
        # same thread after one restart.
        RECENT=$(sqlite3 "$DB" "SELECT COUNT(*) FROM session_message WHERE session_id='$SESSION' AND (data LIKE '%continue where you left off%' OR data LIKE '%continue from where you left off%') AND time_created > (strftime('%s','now')*1000 - 120000);" 2>/dev/null || echo 0)
        IN_WINDOW=$(sqlite3 "$DB" "SELECT COUNT(*) FROM session_message WHERE session_id='$SESSION' AND (data LIKE '%continue where you left off%' OR data LIKE '%continue from where you left off%') AND time_created > (strftime('%s','now')*1000 - 300000);" 2>/dev/null || echo 0)
      fi
      if [ "${BUSY:-0}" = "1" ]; then
        printf '[%s] [reset-bg] %s is already running after the restart; not duplicating\n' \
          "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$SESSION" >> "$LOG_FILE"
      elif [ "${RECENT:-0}" -gt 0 ]; then
        printf '[%s] [reset-bg] %s already has a resume newer than 2 minutes; not duplicating\n' \
          "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$SESSION" >> "$LOG_FILE"
      elif [ "${IN_WINDOW:-0}" -ge 10 ]; then
        printf '[%s] [reset-bg] %s spent its 10-per-5-minute resume budget; leaving it for a human\n' \
          "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$SESSION" >> "$LOG_FILE"
      else
        HTTP_CODE=$(curl -sS --noproxy '*' -o "$RESP_FILE" -w '%{http_code}' --max-time 15 \
          -u "opencode:$PW" -H 'Content-Type: application/json' \
          -d "$BODY" "$BASE/api/session/$SESSION/prompt" 2>/dev/null)
        if [ "$HTTP_CODE" = "200" ]; then
          printf '[%s] [reset-bg] resumed thread %s after reset (http %s)\n' \
            "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$SESSION" "$HTTP_CODE" >> "$LOG_FILE"
        else
          printf '[%s] [reset-bg] resume POST for %s returned http %s; watchdog will retry\n' \
            "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$SESSION" "$HTTP_CODE" >> "$LOG_FILE"
        fi
      fi
      rm -f "$RESP_FILE" 2>/dev/null || true
    else
      printf '[%s] [reset-bg] service did not become healthy (last http %s); watchdog will retry resume for %s\n' \
        "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$CODE" "$SESSION" >> "$LOG_FILE"
    fi
  fi
else
  STATUS=$?
  printf '[%s] [reset-bg] opencode-proxy reset failed with status %s (session=%s)\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$STATUS" "$SESSION" >> "$LOG_FILE"
fi

exit "$STATUS"
